"""PLAN W-6: restoring a phrase is a checked operation, and the check is in the library.

The trap this file exists for is recorded in `docs/RUNBOOKS.md` section 7.3: a valid but *wrong*
phrase restored with `--force` onto an existing chain used to be accepted silently. The node then
started normally, at the right height, with a changed fingerprint and a balance of zero. It could
only be caught by comparing a number the operator had written down. For the repo-derived default
wallet even that fails: the fingerprint is the same on every fresh node.

So this file tests the four things a restore must decide *before it writes anything*, at the level
the CLI is required to call (`radix_testnet.wallet.preflight_restore`):

1. derivation versioning: a phrase restored under a version this build cannot reproduce, or under
   a version different from the wallet already on disk, is refused with both version names instead
   of silently deriving an empty wallet;
2. rescan: the restored keys are scanned against the local chain and the result is reported, with
   notes found and balance -- and "0 notes found" is a value, not an absence;
3. gap limit: accounts are discovered past the wallet's fixed four, and the report says which
   limit stopped the scan (a note at an index beyond the gap is missed until `--accounts N` says
   to look deeper -- that is the documented consequence, asserted here, not hidden);
4. the wrong-phrase-on-existing-chain preflight: a differing fingerprint requires the explicit
   confirmation flag and says what will be lost, so `--force` alone can never replace a funded
   wallet silently.

The CLI shell that turns these decisions into a command is specified in the W-6 hand-off; these
tests prove the decisions themselves, which is where the bug lived.
"""

import pytest

from radix_core.candidate_b.lattice.spend import Output
from radix_testnet import chain as C
from radix_testnet import mnemonic as M
from radix_testnet import params as P
from radix_testnet import stealth as ST
from radix_testnet import wallet as W
from radix_testnet.wallet import Wallet

PARAMETERS = P.parameters()

#: A phrase whose wallet this chain pays. Derived once per module: the KDF + keygens cost ~1.3 s.
RIGHT_PHRASE = M.new_phrase(128)
WRONG_PHRASE = M.new_phrase(128)


# ----------------------------------------------------------------------- fixtures
@pytest.fixture(scope="module")
def parameters():
    return PARAMETERS


@pytest.fixture(scope="module")
def right_wallet():
    return Wallet.from_mnemonic(RIGHT_PHRASE, PARAMETERS)


@pytest.fixture(scope="module")
def wrong_wallet():
    return Wallet.from_mnemonic(WRONG_PHRASE, PARAMETERS)


def new_chain():
    chain = C.Chain(parameters=PARAMETERS, depth=P.DEPTH, verify=lambda *a, **k: True)
    chain.genesis(P.genesis_allocations(PARAMETERS))
    return chain


def insert(chain, note):
    """Store a note exactly as `Chain._apply` does, without needing a 30-second proof."""
    identifier = C.output_id(note)
    chain.outputs[identifier] = note
    if note.key not in chain.pool:
        chain.pool = [*chain.pool, note.key]
    chain.created_atoms += note.value
    return identifier


@pytest.fixture(scope="module")
def chain_with_history(right_wallet):
    """A chain that paid the right wallet twice: a block reward (plain) and a meta-address note.

    Height 1 and a hinted note, so it also exercises `chain_expects_notes`: a restore that finds
    nothing on this chain has found nothing *where there was something to find*.
    """
    chain = new_chain()
    chain.miner_key = right_wallet.accounts[0].public
    chain.mine(timestamp=C.GENESIS_TIME + C.TARGET_INTERVAL, allow_empty=True)
    meta = ST.MetaAddress.parse(right_wallet.receiving_address(1), PARAMETERS)
    payment = ST.make_payment(meta, PARAMETERS)
    insert(chain, Output(key=payment.public, value=250, hint=payment.hint))
    return chain


# ------------------------------------------------------------- 2. rescan (W-6)
def test_rescan_reports_notes_found_and_balance(right_wallet, chain_with_history):
    """A restore must be able to print "2 notes, balance N" -- not just refresh a list."""
    result = right_wallet.rescan(chain_with_history)

    assert isinstance(result, W.RescanResult)
    assert result.outputs == len(chain_with_history.outputs)
    assert result.unspent_notes == 2, "the block reward and the meta-address note"
    assert result.spent_notes == 0
    assert result.found_anything is True
    assert result.per_account == (1, 1) + (0,) * (len(result.per_account) - 2)
    # The reported balance is the value of exactly the notes the scan says it found.
    assert result.balance == sum(
        note.value for account in right_wallet.accounts for note in account.notes
    )
    assert result.balance > 0
    described = result.describe()
    assert "2 note(s) found" in described
    assert str(result.balance) in described


def test_rescan_counts_notes_that_were_already_spent(right_wallet):
    """Spent history still proves the phrase owns this chain; it must not look like "found nothing"."""
    chain = new_chain()
    account = right_wallet.accounts[0]
    insert(chain, Output(key=account.public, value=500))
    chain.spent_tags.add(account.tag())

    result = right_wallet.rescan(chain)

    assert result.unspent_notes == 0
    assert result.spent_notes == 1
    assert result.balance == 0
    assert result.found_anything is True, "the keys own this chain even though the note is spent"
    assert result.describe() == "1 note(s) found (0 unspent, 1 already spent), balance 0"


def test_rescan_reports_found_nothing_as_a_result(wrong_wallet, chain_with_history):
    """The wrong phrase produces a *report*, not an empty wallet that looks like success."""
    result = wrong_wallet.rescan(chain_with_history)

    assert result.found_anything is False
    assert result.unspent_notes == 0
    assert result.spent_notes == 0
    assert result.balance == 0
    assert result.describe().startswith("0 notes found, balance 0")


# ----------------------------------------------- 1. derivation versioning (W-6)
def test_an_unsupported_derivation_version_is_refused_naming_both_versions():
    """A version this build cannot reproduce can never be derived silently into an empty wallet."""
    with pytest.raises(M.DerivationVersionError) as error:
        W.preflight_restore(RIGHT_PHRASE, PARAMETERS, version="v2")

    message = str(error.value)
    assert "'v2'" in message, "the message must name the refused version"
    assert repr(M.DERIVATION_VERSION) in message, "the message must name the supported version"
    assert "different keys" in message


def test_preflight_refuses_a_bad_phrase_before_any_key_derivation():
    with pytest.raises(M.MnemonicError, match="12, 15, 18, 21 or 24"):
        W.preflight_restore("abandon " * 10, PARAMETERS)


def test_a_version_change_against_the_wallet_on_disk_is_refused_naming_both(monkeypatch):
    """v1 wallet + v2 restore is the silent-empty-wallet case; with both versions known it must refuse."""
    monkeypatch.setattr(M, "KNOWN_DERIVATION_VERSIONS", ("v1", "v2"))
    on_disk = M.format_wallet_file(RIGHT_PHRASE, "v1")

    with pytest.raises(M.DerivationVersionError) as error:
        W.preflight_restore(RIGHT_PHRASE, PARAMETERS, version="v2", existing_phrase=on_disk)

    message = str(error.value)
    assert "'v1'" in message and "'v2'" in message
    assert "unspendable" in message
    # Same phrase, same words: only the version differs, and that is exactly why it must stop.
    assert "records derivation version 'v1'" in message


def test_a_wallet_file_from_an_unknown_version_cannot_be_read_by_this_build():
    # Formatted by hand: this build's formatter refuses to write a version it cannot reproduce,
    # which is the point -- the file could only exist if a newer build wrote it.
    written_by_a_newer_build = (
        M.normalise(RIGHT_PHRASE) + "\n# radix-wallet-derivation=v2"
    )

    with pytest.raises(M.DerivationVersionError) as error:
        W.preflight_restore(
            RIGHT_PHRASE, PARAMETERS, existing_phrase=written_by_a_newer_build
        )

    message = str(error.value)
    assert "'v2'" in message and repr(M.DERIVATION_VERSION) in message


def test_the_notes_decide_between_versions_when_both_are_known(monkeypatch, chain_with_history):
    """"Same notes or a refusal naming both versions": the alternative version *is* probed."""
    monkeypatch.setattr(M, "KNOWN_DERIVATION_VERSIONS", ("v1", "v2"))

    with pytest.raises(M.DerivationVersionError) as error:
        W.preflight_restore(RIGHT_PHRASE, PARAMETERS, version="v2", chain=chain_with_history)

    message = str(error.value)
    assert "'v1'" in message and "'v2'" in message
    assert "0 notes under derivation version 'v2'" in message
    assert "note(s) under 'v1'" in message
    assert "Restore with derivation version 'v1'" in message


# ------------------------------------------- 5. wrong-phrase-on-existing-chain (W-6)
def test_a_wrong_phrase_on_an_existing_chain_requires_explicit_confirmation(
    chain_with_history, right_wallet
):
    """The RUNBOOKS 7.3 trap: valid wrong phrase + --force used to replace silently. Now it stops."""
    on_disk = M.format_wallet_file(RIGHT_PHRASE, "v1")
    right_fingerprint = right_wallet.fingerprint

    preflight = W.preflight_restore(
        WRONG_PHRASE,
        PARAMETERS,
        existing_phrase=on_disk,
        existing_present=True,
        chain=chain_with_history,
    )

    assert preflight.replaces_a_different_wallet is True
    assert preflight.requires_confirmation is True
    reasons = " ".join(preflight.confirmation_reasons())
    assert right_fingerprint in reasons
    assert preflight.fingerprint in reasons
    assert "unspendable" in reasons
    assert "0 notes" in reasons, "the rescan must also say the restored wallet found nothing"

    # `--force` alone is not confirmation: the explicit flag is required, and the refusal says why.
    with pytest.raises(W.WalletError) as error:
        preflight.assert_restore_confirmed(replace_wallet=False)
    refusal = str(error.value)
    assert right_fingerprint in refusal and preflight.fingerprint in refusal
    assert "--replace-wallet" in refusal
    assert "unspendable" in refusal
    # With the explicit flag the preflight proceeds; writing is then the caller's decision.
    assert preflight.assert_restore_confirmed(replace_wallet=True) is None


def test_the_right_phrase_on_an_existing_chain_needs_no_replacement_flag(chain_with_history):
    on_disk = M.format_wallet_file(RIGHT_PHRASE, "v1")
    preflight = W.preflight_restore(
        RIGHT_PHRASE,
        PARAMETERS,
        existing_phrase=on_disk,
        existing_present=True,
        chain=chain_with_history,
    )

    assert preflight.fingerprint_matches is True
    assert preflight.replaces_a_different_wallet is False
    assert preflight.requires_confirmation is False
    assert preflight.assert_restore_confirmed(replace_wallet=False) is None
    assert preflight.rescan.notes_found == 2


def test_an_unreadable_existing_wallet_is_reported_as_unverifiable(chain_with_history):
    """The locked/unknown case: there is no fingerprint to compare, so the tool must say so."""
    preflight = W.preflight_restore(
        RIGHT_PHRASE,
        PARAMETERS,
        existing_phrase=None,
        existing_present=True,
        chain=chain_with_history,
    )

    assert preflight.existing_present is True
    assert preflight.existing_readable is False
    assert preflight.fingerprint_matches is None
    assert preflight.requires_confirmation is True
    reasons = " ".join(preflight.confirmation_reasons())
    assert "could not be read" in reasons
    assert "fingerprint cannot be compared" in reasons
    assert "unspendable" in reasons
    with pytest.raises(W.WalletError, match="--replace-wallet"):
        preflight.assert_restore_confirmed(replace_wallet=False)


def test_a_restore_with_no_chain_reports_that_it_verified_nothing():
    """No chain file means no rescan is possible, and the report must not imply one happened."""
    preflight = W.preflight_restore(RIGHT_PHRASE, PARAMETERS)

    assert preflight.chain_present is False
    report = " ".join(preflight.report_lines())
    assert "no chain file" in report
    assert "nothing was scanned" in report
    assert "not verified" in report
    assert preflight.requires_confirmation is False, "nothing to replace and nothing lost"

    # A whole wallet-file payload (phrase + version line) is also accepted as the phrase text:
    # a user may paste the file contents instead of the words alone.
    from_file = W.preflight_restore(M.format_wallet_file(RIGHT_PHRASE, "v1"), PARAMETERS)
    assert from_file.version == "v1"
    assert from_file.fingerprint == preflight.fingerprint
    assert from_file.phrase == preflight.phrase


# ------------------------------------------------- 4. gap limit and discovery (W-6)
def test_the_gap_limit_misses_a_used_index_beyond_it_and_accounts_reaches_it():
    """The documented consequence, asserted: a note at index GAP_LIMIT is not found automatically."""
    phrase = M.new_phrase(128)
    source = Wallet.from_mnemonic(phrase, PARAMETERS)
    source.extend(W.GAP_LIMIT + 1)
    chain = new_chain()
    insert(chain, Output(key=source.accounts[W.GAP_LIMIT].public, value=777))
    assert W.chain_expects_notes(chain) is True

    restored = Wallet.from_mnemonic(phrase, PARAMETERS)
    discovery = restored.discover(chain)

    # Indices 0..GAP_LIMIT-1 are all unused, so the scan stops exactly where the gap limit says.
    assert discovery.accounts == W.ACCOUNTS == W.GAP_LIMIT
    assert discovery.used == ()
    assert discovery.stopped_at_gap is True
    assert f"gap limit {W.GAP_LIMIT}" in discovery.describe()
    assert restored.rescan(chain).found_anything is False, "the missed note is genuinely missed"

    # What the user must do: say how deep to look. One more account is enough for this chain.
    deeper = restored.discover(chain, minimum_accounts=W.GAP_LIMIT + 1)
    assert deeper.used == (W.GAP_LIMIT,)
    result = restored.rescan(chain)
    assert result.unspent_notes == 1
    assert result.balance == 777
    assert str(777) in result.describe()


def test_chain_expects_notes_ignores_a_chain_that_only_has_its_burned_genesis():
    """A fresh chain's genesis is burned, so "0 notes found" there is expected, not suspicious."""
    fresh = new_chain()
    assert W.chain_expects_notes(fresh) is False
    assert W.chain_expects_notes(None) is False

    # Any output the genesis did not create is history a restored wallet could own. A decoy pool
    # key is a valid-shaped key with no owner, which is all this check looks at.
    insert(fresh, Output(key=fresh.pool[3], value=1))
    assert W.chain_expects_notes(fresh) is True


# ---------------------------------------------------------------- W-6 primitives
def test_fingerprint_of_agrees_with_the_wallets_public_fingerprint(right_wallet):
    """The preflight identifies an existing wallet without deriving keys; it must agree exactly."""
    assert W.fingerprint_of(right_wallet.seed) == right_wallet.fingerprint
    assert len(right_wallet.fingerprint) == 8


def test_a_wallet_file_round_trips_its_derivation_version():
    """The version is written with the phrase and read back; a bare phrase stays valid."""
    formatted = M.format_wallet_file(RIGHT_PHRASE, "v1")
    words, version = M.split_wallet_file(formatted)
    assert words == M.normalise(RIGHT_PHRASE)
    assert version == "v1"
    assert M.split_wallet_file(RIGHT_PHRASE) == (M.normalise(RIGHT_PHRASE), None)


def test_a_wallet_file_with_unknown_metadata_is_refused():
    """Metadata is either understood or an error: silently dropping a line changes the wallet."""
    with pytest.raises(M.MnemonicError, match="unrecognised line"):
        M.split_wallet_file(RIGHT_PHRASE + "\n# something-else=v1")
    with pytest.raises(M.MnemonicError, match="empty derivation version"):
        M.split_wallet_file(RIGHT_PHRASE + "\n# radix-wallet-derivation=")
    with pytest.raises(M.DerivationVersionError):
        M.format_wallet_file(RIGHT_PHRASE, "v2")
    # A phrase text that records a version this build cannot reproduce is refused up front,
    # before any key derivation, naming both versions.
    with pytest.raises(M.DerivationVersionError) as error:
        W.preflight_restore(
            M.normalise(RIGHT_PHRASE) + "\n# radix-wallet-derivation=v2", PARAMETERS
        )
    assert "'v2'" in str(error.value) and repr(M.DERIVATION_VERSION) in str(error.value)


def test_discovery_stops_at_the_account_cap_when_the_gap_limit_is_not_reached():
    """The report distinguishes "stopped at the gap" from "stopped at the cap", so neither hides."""
    wallet = Wallet(seed=b"w6-discovery-cap-test", parameters=PARAMETERS)
    chain = new_chain()
    discovery = wallet.discover(chain, gap_limit=10, minimum_accounts=1, max_accounts=W.ACCOUNTS)
    assert discovery.accounts == W.ACCOUNTS
    assert discovery.stopped_at_gap is False
    assert "scan cap" in discovery.describe()
