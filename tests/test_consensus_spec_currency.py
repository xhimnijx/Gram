"""The normative specification must describe the code it claims to describe.

`docs/CONSENSUS-SPEC.md` is the only artefact a second implementation has. AUDIT-2 M-6 found it
stale and self-contradictory in places a reimplementation must follow: §4 still described the old
BIP-39 genesis (the allocation is burned now), §9 did not know about `coinbase_output_id`, §5 and
§12.1 disagreed on coinbase length, §12 omitted `check_version`, and notes B/F/H described code that
no longer existed. The vectors only covered the genesis state root, so none of it was caught.

These checks are deliberately narrow and literal: each one corresponds to a defect the audit named,
and each would have failed against the pre-fix document. They are not a proof of prose correctness —
the vectors are that — but they stop the specific stale claims coming back.
"""

import pathlib

from radix_core.candidate_b.lattice.params import SMILE
from radix_testnet import chain as C
from radix_testnet import params as P

ROOT = pathlib.Path(__file__).resolve().parent.parent
SPEC = ROOT / "docs" / "CONSENSUS-SPEC.md"


def spec_text() -> str:
    return SPEC.read_text(encoding="utf-8")


def test_the_spec_describes_the_burned_genesis_not_a_mnemonic():
    """§4 used to say the allocation is `Wallet.from_mnemonic(GENESIS_MNEMONIC)`.

    The code derives hash-to-key outputs for which no secret exists. A node implemented from the old
    §4 derives a different block zero and a different network.
    """
    text = spec_text()
    for stale in ("GENESIS_MNEMONIC", "abandon abandon", "Wallet.from_mnemonic"):
        assert stale not in text, f"§4 is stale: it still mentions {stale!r}"
    assert "burned" in text.lower()
    assert "hash-to-key" in text, "the specification does not describe the burned-key derivation"
    assert P.GENESIS_VERSION in text
    assert "RADIX_GENESIS_SEED" in text, "the operator seed override is part of the genesis format"


def test_the_spec_documents_the_scoped_reward_identity():
    """§9 used to define only `output_id = SHA256(note_frame)`, which collides for equal rewards."""
    text = spec_text()
    assert "coinbase_output_id" in text
    assert "b\"coinbase\"" in text or "'coinbase'" in text
    assert "output_id  = SHA256(note_frame)" not in text


def test_the_spec_and_the_limits_step_agree_on_coinbase_length():
    """§5 said 2048 bytes, §12.1 only required a multiple of 512; the limits step now says 2048."""
    text = spec_text()
    expected = SMILE.matrix_rows * SMILE.ring_degree * 4
    assert str(expected) in text
    assert "multiple of 512" not in text
    # And the state-root section no longer claims the root is optional (note H is marked resolved,
    # so the old claim is only allowed as a superseded description).
    assert "**H. The state root is optional in practice.**" not in text
    assert "where it should be mandatory" not in text


def test_the_spec_validation_order_starts_with_the_version_check():
    """§12 omitted `check_version`, which `append` runs first."""
    text = spec_text()
    assert "check_version" in text
    version_position = text.index("check_version")
    limits_position = text.index("check_limits", version_position)
    assert version_position < limits_position, (
        "the validation order must put the version check before the limits check"
    )


def test_the_spec_difficulty_rule_is_integer_exact():
    """The old text told implementers to match `int(base · average / 120)`, a float expression."""
    text = spec_text()
    assert "int(base · average / TARGET_INTERVAL)" not in text
    assert "int(base * (average / TARGET_INTERVAL))" not in text
    assert "base * weighted // (weights * TARGET_INTERVAL)" in text
    assert "difficulty_rounding" in text, "the rounding vector is not referenced"


def test_the_spec_difficulty_rule_states_the_d13_input_guards():
    """D13 is a consensus rule: a third party must be able to implement both guards from §11.

    The code, the vectors and the specification are three separate claims; this pins the third.
    A spec that still says "max(1, solve)" would produce a chain that time-warps.
    """
    text = spec_text()
    assert "A zero or negative solve time MUST be floored to 1 second" not in text, (
        "the spec still states the vulnerable post-subtraction floor as a rule"
    )
    for token in ("sanitised", "SOLVE_CLAMP", "720", "D13"):
        assert token in text, f"§11 does not state the D13 guard token {token!r}"


def test_the_superseded_notes_no_longer_describe_the_old_code():
    """Notes B/F/H were descriptions of code that no longer exists."""
    text = spec_text()
    stale_claims = (
        "The code has **no version field**",
        "unused-in-consensus function",
        "validates the root only when",
        "The check is mandatory in intent and optional in code",
    )
    for claim in stale_claims:
        assert claim not in text, f"the notes still repeat a superseded claim: {claim!r}"


def test_the_spec_documents_finality_and_the_medium_severity_hardening():
    """The M-1/M-2/M-3/M-4/M-5 changes must be findable in the normative text, not only the tests."""
    text = spec_text()
    assert "finalized_height" in text
    assert "common prefix" in text
    # Ring rules: canonical indices, distinct keys, key-level maturity.
    for token in ("canonical", "distinct keys", "immature"):
        assert token in text, f"the specification does not describe the {token!r} rule"
    assert "check_limits" in text
    assert "COINBASE_MATURITY" in text
    for token in ("K.", "L.", "M.", "N.", "O."):
        assert token in text, "the revision-change notes lost an item"


def test_the_spec_header_sizes_match_the_parameter_arity():
    """§5's exact byte counts must follow from k, d and the header layout."""
    text = spec_text()
    fixed_with_roots = 2 + 8 + 32 + 32 + 8 + 8 + 8 + 32 + 32
    full_coinbase = SMILE.matrix_rows * SMILE.ring_degree * 4
    mined_header = fixed_with_roots + full_coinbase
    genesis_header = fixed_with_roots - 32
    assert str(mined_header) in text, f"the spec does not state the {mined_header}-byte header"
    assert str(genesis_header) in text, f"the spec does not state the {genesis_header}-byte header"
    assert C.PROTOCOL_VERSION == 2  # the spec table's value; a bump must edit this test too
    assert C.MIN_PROTOCOL_VERSION == 2
    # D13: the retired version must be refused by name in the specification as well, because a
    # second implementation has to know that version 1 blocks are not merely old but invalid.
    assert "RETIRED_PROTOCOL_VERSIONS" in text
    assert "D13" in text
