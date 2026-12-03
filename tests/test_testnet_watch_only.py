"""W-5: a watch-only wallet follows the chain without holding the spend secret.

The done-when is one property, and every test here is an attack on it or an instance of it:

* **It works.** A watch-only wallet detects incoming one-time payments, reports the same
  spent/unspent counts and balance as the full wallet that exported it, and follows new blocks
  incrementally. The report-equality test is the strongest form of "follows the chain": the two
  scans are compared field for field, not spot-checked.
* **It cannot sign, and not merely by convention.** The negative tests are written the way the
  earlier `radix_core...stealth` meta-address BUG should have been caught: they do not look for a
  method name. `test_the_exported_object_graph_contains_no_spend_secret` walks everything the
  watch-only wallet can reach and fails on any value equal to a spend secret `k`, a one-time
  secret `p`, the wallet seed or the phrase -- whatever the field holding it is called. It also
  fails on any polynomial tuple that is not one of the *public* values (the spend public key, a
  tag image, a note key), so "a secret under a different name" is caught by the data, not the
  label. `test_the_watch_key_is_closed` shows the object cannot be given a secret afterwards
  (`slots=True`), and the refusal tests show that handing it a spend request fails by name.
* **The algebra agrees.** The only witness the watch-only wallet can form is the shift `delta`;
  `test_the_shift_a_watch_key_can_form_is_not_the_note_secret` shows that `A·delta` is not the
  note's public key -- a signature made with it would verify against a key that is not in the
  ring, so the note stays unspendable without `k`. The tag it derives is public by design
  (`T_K + A'·delta` is the nullifier a spend publishes), and that is exactly why the watch-only
  balance can be exact without the spend key.

Fixture style follows `test_testnet_stealth.py`: notes are stored as `Chain._apply` stores them
(`insert`) so the scan is exercised at the ledger interface without paying for proofs. The one
thing a real spend contributes to these properties is `tag in chain.spent_tags`, which the
spent-status tests set directly and say so.
"""

import dataclasses
import inspect
import random

import pytest
from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM768PrivateKey

from radix_core.candidate_b.lattice import ring
from radix_core.candidate_b.lattice import stealth as LATTICE
from radix_core.candidate_b.lattice.spend import Output
from radix_testnet import chain as C
from radix_testnet import params as P
from radix_testnet import stealth as ST
from radix_testnet.wallet import (
    Account,
    OwnedNote,
    Wallet,
    WalletError,
    WatchNote,
    WatchOnlyAccount,
    WatchOnlyError,
    WatchOnlyWallet,
)

PARAMETERS = P.parameters()


# ----------------------------------------------------------------------- fixtures
def wallet(seed: bytes) -> Wallet:
    return Wallet(seed=seed, parameters=PARAMETERS)


def new_chain() -> C.Chain:
    chain = C.Chain(parameters=PARAMETERS, depth=P.DEPTH, verify=lambda *a, **k: True)
    chain.genesis(P.genesis_allocations(PARAMETERS))
    return chain


def insert(chain: C.Chain, note: Output) -> bytes:
    """Store a note exactly as `Chain._apply` does, without needing a 30-second proof."""
    identifier = C.output_id(note)
    chain.outputs[identifier] = note
    chain.pool = [*chain.pool, note.key]
    chain.created_atoms += note.value
    return identifier


def pay(chain: C.Chain, recipient: Wallet, index: int, value: int):
    """The output a meta-address payment creates, stored on `chain`."""
    payment = ST.make_payment(recipient.meta_address(index), PARAMETERS)
    note = Output(key=payment.public, value=value, hint=payment.hint)
    insert(chain, note)
    return note, payment


def random_key(seed: int) -> tuple:
    """A valid public key that is nobody's: what a hostile payer uses for its own output."""
    rng = random.Random(seed)
    return tuple(ring.sample_uniform(rng) for _ in range(4))


# ------------------------------------------------------------------ it works
def test_a_watch_only_wallet_is_exported_from_a_full_wallet():
    full = wallet(b"watch-export-full")
    watch = full.export_watch_only()

    assert isinstance(watch, WatchOnlyWallet)
    assert all(isinstance(account, WatchOnlyAccount) for account in watch.accounts)
    assert [account.index for account in watch.accounts] == [0, 1, 2, 3]
    assert [account.receiving_address() for account in watch.accounts] == [
        full.receiving_address(index) for index in range(4)
    ]
    assert [account.watch.view_public for account in watch.accounts] == [
        full.accounts[index].view_public() for index in range(4)
    ]
    # The published data is the same; the export is a capability, not a copy of the wallet.
    for index, account in enumerate(watch.accounts):
        assert account.watch.spend_public == full.accounts[index].public
        assert account.watch.tag_image == ST.tag_image(
            full.accounts[index].secret, PARAMETERS
        )


def test_the_watch_only_wallet_finds_incoming_one_time_payments():
    full = wallet(b"watch-detect-full")
    watch = full.export_watch_only()
    chain = new_chain()
    first, _ = pay(chain, full, 0, 100)
    second, _ = pay(chain, full, 0, 250)
    third, _ = pay(chain, full, 1, 500)

    assert watch.scan(chain) == 3
    assert watch.balance == 850
    assert all(isinstance(note, WatchNote) for note in watch.notes)
    assert sorted(note.value for note in watch.notes) == [100, 250, 500]
    assert {note.key for note in watch.notes} == {first.key, second.key, third.key}
    assert sorted(note.account for note in watch.notes) == [0, 0, 1]
    # One hint per payment: account 0 matches two directly, and the account-1 payment costs two
    # decapsulations (account 0 does not match it). That is the scan's cheap filter, counted.
    assert watch.last_scan_cost["decapsulations"] == 1 + 1 + 2
    assert watch.last_scan_cost["claim_checks"] == 3


def test_the_watch_only_report_is_identical_to_the_full_wallets():
    """The strongest form of "follows the chain": the two scans are compared field for field."""
    full = wallet(b"watch-report-full")
    watch = full.export_watch_only()
    chain = new_chain()

    pay(chain, full, 0, 100)
    pay(chain, full, 0, 250)
    pay(chain, full, 2, 40)
    plain = Output(key=full.accounts[1].public, value=70)  # a pre-C-8 payment
    insert(chain, plain)
    # A hostile hint: authenticates under our published viewing key, opens nobody's note.
    hostile = ST.make_payment(full.meta_address(0), PARAMETERS)
    insert(chain, Output(key=random_key(1), value=1_000_000, hint=hostile.hint))
    # A payment to somebody else, and ordinary pre-C-8 outputs.
    pay(chain, wallet(b"watch-report-other"), 0, 999)
    for fill in range(3):
        insert(chain, Output(key=random_key(100 + fill), value=fill + 1))

    watched = watch.rescan(chain)
    owned = full.rescan(chain)

    for field in (
        "outputs",
        "unspent_notes",
        "spent_notes",
        "balance",
        "per_account",
    ):
        assert getattr(watched, field) == getattr(owned, field), field
    assert watched.outputs == len(chain.outputs)
    assert watched.balance == full.balance == 100 + 250 + 40 + 70
    assert watched.spent_notes == 0
    # Same notes, same owners, same tags -- the tag is derived from public data and equals the
    # one the full wallet will publish when it spends.
    assert [(note.key, note.value, note.account, note.tag) for note in watch.notes] == [
        (note.key, note.value, note.account, note.tag)
        for note in full.accounts[0].notes + full.accounts[1].notes + full.accounts[2].notes
    ]
    # The hostile hint cost exactly one ownership check and nothing else; the balance is honest.
    assert watch.last_scan_cost["claim_checks"] == 4
    assert watch.last_scan_cost["plain"] == 1
    assert watch.balance == full.balance


def test_the_watch_only_wallet_reports_spent_notes_exactly():
    """A tag on the chain is what "spent" means; a watch-only wallet can read it without `k`.

    The ledger condition a real spend produces is `tag in chain.spent_tags`. This sets it
    directly (a proof would take ~30 s and changes nothing else the scan reads) and then requires
    the watch-only report to equal the full wallet's.
    """
    full = wallet(b"watch-spent-full")
    watch = full.export_watch_only()
    chain = new_chain()
    one, _ = pay(chain, full, 0, 100)
    two, _ = pay(chain, full, 0, 250)
    plain = Output(key=full.accounts[0].public, value=70)
    insert(chain, plain)

    assert watch.scan(chain) == 3
    full.scan(chain)
    spent_hinted = next(note for note in watch.notes if note.value == 100)
    owned = next(
        note for account in full.accounts for note in account.notes if note.value == 100
    )
    assert spent_hinted.tag == owned.tag, (
        "the tag a watch-only wallet derives from public data must be the tag the spend reveals"
    )
    plain_tag = watch.accounts[0].plain_tag()
    assert plain_tag == full.accounts[0].tag(), (
        "the published tag image must encode to the same tag the full wallet computes from k"
    )
    chain.spent_tags.add(spent_hinted.tag)
    chain.spent_tags.add(plain_tag)

    watched = watch.rescan(chain)
    owned_report = full.rescan(chain)
    assert watched.spent_notes == owned_report.spent_notes == 2
    assert watched.unspent_notes == owned_report.unspent_notes == 1
    assert watched.balance == owned_report.balance == 250
    assert [note.value for note in watch.notes] == [250]


def test_the_watch_only_wallet_follows_new_outputs_incrementally():
    full = wallet(b"watch-follow-full")
    watch = full.export_watch_only()
    chain = new_chain()
    pay(chain, full, 0, 10)
    assert watch.scan(chain) == 1
    first_cost = dict(watch.last_scan_cost)

    fresh = [pay(chain, full, 0, value)[0] for value in (20, 30)]
    assert watch.scan(chain) == 3
    # Old outputs are resolved from the cache: only the two new hints paid a decapsulation.
    assert watch.last_scan_cost["decapsulations"] == 2
    assert watch.last_scan_cost["claim_checks"] == 2
    assert watch.last_scan_cost["cached"] == first_cost["hinted"]
    assert watch.last_scan_cost["outputs"] == first_cost["outputs"] + 2
    assert {note.key for note in watch.notes} >= {note.key for note in fresh}
    assert watch.balance == 60


def test_the_watch_only_account_set_is_fixed_and_indices_are_preserved():
    """A partial export keeps the account numbers, so a report lines up with the full wallet."""
    full = wallet(b"watch-partial-full")
    watch = full.export_watch_only(indices=(2, 3))
    assert [account.index for account in watch.accounts] == [2, 3]
    assert [account.receiving_address() for account in watch.accounts] == [
        full.receiving_address(2),
        full.receiving_address(3),
    ]
    chain = new_chain()
    pay(chain, full, 2, 90)
    pay(chain, full, 3, 5)
    pay(chain, full, 0, 1000)  # not delegated: the watch-only wallet must not see it

    assert watch.scan(chain) == 2
    assert watch.balance == 95
    assert sorted(note.account for note in watch.notes) == [2, 3]
    full.scan(chain)
    watched_by_index = {note.account: note.value for note in watch.notes}
    assert watched_by_index == {2: 90, 3: 5}
    # The account set is fixed: there is no "derive the next one", because that needs the seed.
    assert not hasattr(watch, "discover")
    assert not hasattr(watch, "extend")
    # Two exports of one account would be two keys under one account number: refused.
    with pytest.raises(WalletError, match="account index"):
        full.export_watch_only(indices=(2, 2))


def test_a_wrong_watch_key_sees_nothing_and_pays_no_lattice_arithmetic():
    """The view key is the capability. A wallet exported for another chain sees no notes."""
    stranger = wallet(b"watch-stranger-full").export_watch_only()
    chain = new_chain()
    pay(chain, wallet(b"watch-victim-full"), 0, 500)

    ring.reset_mul_count()
    assert stranger.scan(chain) == 0
    assert stranger.balance == 0
    assert ring.MUL_COUNT == 0, "a foreign viewing key must not cost lattice arithmetic"
    assert stranger.last_scan_cost["claim_checks"] == 0
    assert stranger.last_scan_cost["decapsulations"] == len(stranger.accounts), (
        "one hint, decapsulated once per account before the scan gives up on it"
    )


# ------------------------------------------------- the capability boundary (negative)
def test_the_watch_only_wallet_refuses_every_spending_entry_point():
    """Handing a watch-only wallet a spend request fails, by name, before any lattice work."""
    full = wallet(b"watch-refusal-full")
    watch = full.export_watch_only()
    chain = new_chain()
    pay(chain, full, 0, 100)
    watch.scan(chain)

    for call in (
        lambda: watch.build_spend(chain, full.receiving_address(1), 10, 1),
        lambda: watch.build_spend(chain, full.receiving_address(1), 10, 1, random.Random(0)),
        lambda: watch.build_replacement(chain, {"fee": 1, "tags": []}, full.receiving_address(1), 10, 2),
        lambda: watch.cancel_spend(chain, {"fee": 1, "tags": []}, 2),
    ):
        with pytest.raises(WatchOnlyError, match="watch-only wallet"):
            call()
    # It is not a Wallet and is not derived from one: there is no inherited spending code path.
    assert not isinstance(watch, Wallet)
    assert not issubclass(WatchOnlyWallet, Wallet)
    assert Wallet not in type(watch).__mro__


def test_the_watch_key_is_closed_so_a_secret_cannot_be_attached_later():
    """`slots=True` is one half of "impossible by accident": no open object to stash a key in.

    The other half is in `__post_init__`: the types only accept a `stealth.WatchKey`, and a
    `WatchKey` cannot be altered afterwards. Frozen+slots dataclasses raise `FrozenInstanceError`
    (an `AttributeError`) for an existing field and a bare `TypeError` for a new name -- both are a
    refusal, so the test accepts either for the attach attempt and pins the immutable case exactly.
    """
    full = wallet(b"watch-closed-full")
    watch = full.export_watch_only()
    account = watch.accounts[0]
    with pytest.raises(AttributeError):
        watch.spend_secret = full.accounts[0].secret  # type: ignore[attr-defined]
    with pytest.raises(AttributeError):
        account.secret = full.accounts[0].secret  # type: ignore[attr-defined]
    with pytest.raises(AttributeError):
        watch.accounts[0].watch.meta = full.meta_address(1)  # type: ignore[misc]
    with pytest.raises(AttributeError):
        watch.accounts[0].watch.view_secret = full.accounts[1].view_secret  # type: ignore[misc]
    with pytest.raises((AttributeError, TypeError)):
        watch.accounts[0].watch.spend_secret = full.accounts[0].secret  # type: ignore[attr-defined]
    assert not hasattr(watch, "__dict__")
    assert not hasattr(account, "__dict__")
    assert not hasattr(watch.accounts[0].watch, "__dict__")

    # No spend-capable object is accepted where a viewing capability belongs.
    with pytest.raises(WalletError, match="WatchKey"):
        WatchOnlyWallet.from_watch_keys([full], PARAMETERS)
    with pytest.raises(WalletError, match="WatchKey"):
        WatchOnlyWallet.from_watch_keys([full.accounts[0]], PARAMETERS)
    with pytest.raises(WalletError, match="WatchOnlyAccount"):
        WatchOnlyWallet(parameters=PARAMETERS, accounts=[full.accounts[0]])
    with pytest.raises(WalletError, match="at least one"):
        WatchOnlyWallet.from_watch_keys([], PARAMETERS)


# ------------------------------------------------------------------ data audit
def _walk(root, *, skip=()):
    """Every object reachable from `root`, as a flat list, skipping named public containers.

    The walker is generic on purpose: a dataclass, a dict, a list or an object with `__dict__` is
    treated the same, so a secret cannot hide by being placed in a field with an unexpected name.
    `skip` holds objects that are public protocol parameters (matrices `A` and `A'`) which are
    legitimately shared with the full wallet and would otherwise look like key material.
    """
    found = []
    pending = [root]
    seen: set[int] = set()
    while pending:
        value = pending.pop()
        identifier = id(value)
        if identifier in seen:
            continue
        seen.add(identifier)
        found.append(value)
        if any(value is item for item in skip):
            continue
        if isinstance(value, (bytes, bytearray, str, int, float, bool, type(None))):
            continue
        if isinstance(value, MLKEM768PrivateKey):
            # An opaque backend object. It is the *view* key (the account holds the same kind of
            # object), so it is a leaf; PyCA gives no API to enumerate its internal state.
            continue
        if dataclasses.is_dataclass(value):
            for item in dataclasses.fields(value):
                pending.append(getattr(value, item.name))
            continue
        if isinstance(value, dict):
            pending.extend(value.keys())
            pending.extend(value.values())
            continue
        if isinstance(value, (list, tuple, set, frozenset)):
            pending.extend(value)
            continue
        attributes = getattr(value, "__dict__", None)
        if attributes:
            pending.extend(attributes.values())
        # Anything else (a C object, a module, a type, ...) has no enumerable state here.
    return found


def _polynomial_tuples(values):
    """`(poly, ...)` key material: the shape every spend secret and public key has."""
    found = []
    for value in values:
        if not isinstance(value, tuple) or not value:
            continue
        if all(
            isinstance(poly, tuple)
            and poly
            and all(isinstance(coefficient, int) for coefficient in poly)
            for poly in value
        ):
            found.append(value)
    return found


def _long_int_sequences(values):
    """Every tuple/list of ints long enough to be a polynomial (or a flattened secret)."""
    found = []
    for value in values:
        if (
            isinstance(value, (tuple, list))
            and len(value) > 8
            and all(isinstance(coefficient, int) for coefficient in value)
        ):
            found.append(tuple(value))
    return found


def test_the_exported_object_graph_contains_no_spend_secret():
    """The check the old `radix_core...stealth` meta-address never made: look at the DATA.

    The earlier defect published the spend secret under a dict key named `"spend"`, and its test
    passed because no key was literally named `"secret"`. This walks everything the watch-only
    wallet can reach and compares **values** against every secret the full wallet holds:

    * the spend secret `k` and its encoding, per account;
    * every one-time secret `p = k + XOF(S)` the full wallet detected, and its encoding;
    * the wallet seed and the recovery phrase.

    It then asserts that every polynomial tuple reachable from the watch-only wallet is one of the
    known public values (spend public keys, tag images, note keys). A spend secret renamed to
    anything at all fails both halves.
    """
    full = wallet(b"watch-audit-full")
    chain = new_chain()
    pay(chain, full, 0, 100)
    pay(chain, full, 1, 200)
    full.scan(chain)
    watch = full.export_watch_only()
    watch.scan(chain)
    assert watch.notes, "the fixture must have notes for the audit to mean anything"

    account_secrets = [account.secret for account in full.accounts]
    one_time_secrets = [
        note.secret for account in full.accounts for note in account.notes
    ]
    assert one_time_secrets, "the fixture must have detected notes"
    forbidden_tuples = account_secrets + one_time_secrets
    forbidden_bytes = {
        blob
        for blob in (
            full.seed,
            b"".join(ring.encode(poly) for account in full.accounts for poly in account.secret),
            *(
                b"".join(ring.encode(poly) for poly in secret)
                for secret in one_time_secrets
            ),
            (full.phrase.encode("utf-8") if full.phrase else b""),
        )
        if blob
    }

    values = _walk(watch, skip=(watch.parameters,))
    polynomials = _polynomial_tuples(values)
    assert polynomials, "the walker must see the public keys, or it is looking at nothing"
    for secret in forbidden_tuples:
        assert not any(value == secret for value in polynomials), (
            "a spend secret (or one-time secret) is reachable from the watch-only wallet"
        )
    for value in values:
        if isinstance(value, (bytes, bytearray)):
            assert not any(secret in value for secret in forbidden_bytes), (
                "the seed, the phrase or an encoded spend secret is reachable from the "
                "watch-only wallet"
            )
        elif isinstance(value, str):
            lowered = value.lower()
            assert not any(secret.hex() in lowered for secret in forbidden_bytes), (
                "the seed, the phrase or an encoded spend secret is reachable from the "
                "watch-only wallet as text"
            )

    public_values = {
        full.accounts[index].public for index in range(len(full.accounts))
    } | {
        ST.tag_image(account.secret, PARAMETERS) for account in full.accounts
    } | {note.output.key for note in watch.notes}
    unexpected = [value for value in polynomials if value not in public_values]
    assert unexpected == [], (
        "the watch-only wallet carries polynomial key material that is neither a published key "
        "nor a note's public key"
    )

    # The same check for a secret that was flattened into bare integers instead of kept as a
    # polynomial: every long integer sequence must be a polynomial from one of the public keys.
    public_polynomials = {poly for key in public_values for poly in key}
    flattened = [
        sequence
        for sequence in _long_int_sequences(values)
        if sequence not in public_polynomials
    ]
    assert flattened == [], (
        "the watch-only wallet carries a long integer sequence that is not a public polynomial"
    )

    # And the capability is genuinely absent, not hidden behind a wrapper.
    assert not any(isinstance(value, (Wallet, Account, OwnedNote)) for value in values)


def test_the_shift_a_watch_key_can_form_is_not_the_note_secret():
    """The only witness a watch key can compute is `delta`, and it does not open the note.

    `A·(k + delta)` is the note key; `A·delta` is what a signature made with `delta` would verify
    against, and it is not the note key -- so the note stays unspendable without `k`. The tag is
    public either way, which is why spent status is knowable and spending is not.
    """
    full = wallet(b"watch-algebra-full")
    watch = full.export_watch_only()
    chain = new_chain()
    _, payment = pay(chain, full, 0, 100)
    watch.scan(chain)
    note = watch.notes[0]

    shared = ST.open_hint_with_key(watch.accounts[0].view_key(), payment.hint)
    assert shared == payment.shared_secret
    shift = LATTICE.short_shift(shared, PARAMETERS)
    assert LATTICE.public_of(shift, PARAMETERS) != note.key, (
        "a signature with the shift as its witness would verify against the note"
    )
    note_public = tuple(
        ring.add(a, b, PARAMETERS.smile) for a, b in zip(
            watch.accounts[0].watch.spend_public, LATTICE.public_of(shift, PARAMETERS)
        )
    )
    assert note_public == note.key
    # `spend_secret` is the only function that forms `p`, and it takes the account secret --
    # which the watch-only wallet has no way to supply.
    assert "account_secret" in inspect.signature(ST.spend_secret).parameters
    account_secret = full.accounts[0].secret
    one_time = ST.spend_secret(account_secret, shared, PARAMETERS)
    assert one_time != shift
    # The tag it derived is the tag `A'·p` the spend publishes: public data, not a capability.
    assert C.tag_to_bytes(ST.received_tag(watch.accounts[0].watch.tag_image, shared, PARAMETERS)) == note.tag
    assert C.tag_to_bytes(LATTICE.tag_of(one_time, PARAMETERS)) == note.tag


def test_the_watch_key_text_round_trips_and_carries_no_spend_key():
    full = wallet(b"watch-export-text")
    watch = full.export_watch_only(indices=(0,))
    text = watch.accounts[0].watch.encode(PARAMETERS)
    assert text.startswith("gramw1")
    parsed = ST.WatchKey.parse(text, PARAMETERS)
    assert parsed == watch.accounts[0].watch
    assert parsed.index == 0
    assert ST.is_meta_address(text) is False
    assert ST.is_watch_key(text) is True
    assert ST.is_watch_key(full.receiving_address(0)) is False
    assert ST.is_meta_address(full.receiving_address(0)) is True
    # The text is the viewing capability and a 72-bit checksum; it contains no spend key.
    secret_bytes = b"".join(ring.encode(poly) for poly in full.accounts[0].secret)
    assert secret_bytes not in text.encode("ascii")
    assert full.seed not in text.encode("ascii")
    with pytest.raises(ST.StealthError, match="exactly"):
        ST.WatchKey.parse(text[:-1], PARAMETERS)
    with pytest.raises(ST.StealthError, match="checksum"):
        ST.WatchKey.parse(text[:-1] + ("A" if text[-1] != "A" else "B"), PARAMETERS)
    with pytest.raises(ST.StealthError, match="version"):
        version_at = len(ST.WATCH_PREFIXES[ST.DEFAULT_NETWORK]) + 1
        ST.WatchKey.parse(
            text[:version_at] + "9" + text[version_at + 1 :], PARAMETERS
        )
    # A meta-address is not a watch key.
    with pytest.raises(ST.StealthError, match="unknown network token"):
        ST.WatchKey.parse(full.receiving_address(0), PARAMETERS)
    # A watch key from another network is refused by name rather than scanned against this chain.
    parsed_meta = ST.MetaAddress.parse(full.receiving_address(0), PARAMETERS)
    foreign = ST.WatchKey(
        meta=ST.MetaAddress(
            spend_public=parsed_meta.spend_public,
            tag_image=parsed_meta.tag_image,
            view_public=parsed_meta.view_public,
            network="mainnet",
        ),
        view_secret=full.accounts[0].view_secret,
        index=0,
    )
    foreign_text = foreign.encode(PARAMETERS)
    assert foreign_text.startswith("grmnw1")
    with pytest.raises(ST.StealthError, match="mainnet"):
        ST.WatchKey.parse(foreign_text, PARAMETERS)


def test_the_new_stealth_entry_points_validate_their_arguments():
    """The W-5 additions to `stealth` are public API now, so their refusals are pinned."""
    full = wallet(b"watch-api-full")
    payment = ST.make_payment(full.meta_address(0), PARAMETERS)
    account = full.accounts[0]

    with pytest.raises(ST.StealthError, match="ML-KEM-768 decapsulation key"):
        ST.open_hint_with_key(b"not a key", payment.hint)
    with pytest.raises(ST.StealthError, match="viewing secret"):
        ST.decapsulation_key(b"short")
    with pytest.raises(ST.StealthError, match="tag image"):
        ST.received_tag((), payment.shared_secret, PARAMETERS)
    with pytest.raises(ST.StealthError, match="shared secret"):
        ST.received_tag(ST.tag_image(account.secret, PARAMETERS), b"", PARAMETERS)

    # The one-shot form and the cached-key form agree, including on a hint that is not ours.
    one_shot = ST.open_hint(account.view_secret, payment.hint)
    cached = ST.open_hint_with_key(account.view_key(), payment.hint)
    assert one_shot == cached == payment.shared_secret
    assert ST.open_hint_with_key(account.view_key(), b"short") is None
    assert ST.open_hint_with_key(account.view_key(), bytes(ST.HINT_BYTES)) is None


def test_a_view_secret_that_does_not_match_the_meta_address_is_refused():
    """A watch key that could never open its own payments is an error, not an empty wallet."""
    full = wallet(b"watch-pairing-full")
    account = full.accounts[0]
    with pytest.raises(ST.StealthError, match="does not match"):
        ST.WatchKey(
            meta=account.meta(), view_secret=full.accounts[1].view_secret, index=0
        )
    with pytest.raises(ST.StealthError):
        ST.WatchKey(meta=account.meta(), view_secret=b"short", index=0)
    with pytest.raises(ST.StealthError, match="index"):
        ST.WatchKey(meta=account.meta(), view_secret=account.view_secret, index=-1)
    with pytest.raises(WalletError):
        full.export_watch_key(99)
    with pytest.raises(WalletError):
        full.export_watch_only(indices=())


# ------------------------------------------------------------------ cache, counted
def test_the_scan_cache_saves_the_filter_and_the_ownership_check():
    """What the cache actually saves, as exact counts rather than an adjective."""
    full = wallet(b"watch-cache-full")
    watch = full.export_watch_only()
    chain = new_chain()
    pay(chain, full, 0, 10)
    pay(chain, full, 1, 20)
    # A hostile hint authenticates under the published viewing key but opens no note.
    hostile = ST.make_payment(full.meta_address(0), PARAMETERS)
    insert(chain, Output(key=random_key(7), value=1_000_000, hint=hostile.hint))

    ring.reset_mul_count()
    assert watch.scan(chain) == 2
    first = dict(watch.last_scan_cost)
    assert first["decapsulations"] == 4, (
        "one decapsulation for the account-0 note, two for the account-1 note (account 0 does "
        "not match it), one for the hostile hint"
    )
    assert first["claim_checks"] == 3
    assert first["cached"] == 0
    assert ring.MUL_COUNT == 2 * (52 + 13) + 52, (
        "one ownership check and one tag per note that is ours, plus one ownership check for the "
        "hostile hint that authenticated"
    )

    ring.reset_mul_count()
    assert watch.scan(chain) == 2
    second = dict(watch.last_scan_cost)
    assert second["decapsulations"] == 0, "the cache resolves a seen hint without decapsulating"
    assert second["claim_checks"] == 0
    assert second["cached"] == first["hinted"]
    assert ring.MUL_COUNT == 0, "a cached scan pays no lattice arithmetic"
    assert second["outputs"] == first["outputs"], (
        "the cache does not skip outputs; it skips the work per output -- see "
        "docs/W-5-VIEW-KEYS.md on why a cursor is the next step, not this one"
    )
