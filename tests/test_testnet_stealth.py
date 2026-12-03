"""C-8: one-time addressing, measured rather than asserted.

The claim this file tests is the project's whole proposition: **two payments to one address must
not be linkable on chain**, while the recipient's wallet still finds both. It also pins the cost
of that privacy, because "efficient enough to be usable" is a number, not an adjective.

The structure:

1. **The meta-address** is public data (spend public key, tag image, ML-KEM viewing public key) and
   validates like an address (checksum, network, version, strict length). The pre-C-8 helper
   `radix_core...stealth.meta_address` publishes the *secret* spend key under `"spend"`; this
   module's meta-address does not, and the difference is the reason this module exists.
2. **A payment is fresh**: every call derives a new one-time key, its tag, and a sealed hint. The
   sender never holds `k`, so it cannot form `p = k + XOF(S)`.
3. **Detection is per viewing key**: the recipient finds its notes, a wrong viewing key finds
   nothing, and a payment to another address is invisible.
4. **Scan cost**: counted, exactly -- decapsulations, ownership checks and ring multiplications.
   A note that is not ours costs no lattice arithmetic at all; a note that is costs one
   matrix-vector product and one tag, once, and is cached.
5. **Linkability, before and after**: with the pre-C-8 static payment the two on-chain keys are
   equal (linked by key reuse); with one-time addressing they are distinct, no public field is
   shared, and the recipient still finds both.
"""

import inspect
import random
import time

import pytest

from radix_core.candidate_b.lattice import ring
from radix_core.candidate_b.lattice.params import SMILE
from radix_core.candidate_b.lattice.spend import Output
from radix_testnet import address as A
from radix_testnet import chain as C
from radix_testnet import mnemonic as M
from radix_testnet import params as P
from radix_testnet import stealth as ST
from radix_testnet.wallet import Wallet, WalletError

PARAMETERS = P.parameters()


# ----------------------------------------------------------------------- helpers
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


def pay(chain: C.Chain, recipient: Wallet, index: int, value: int) -> tuple[Output, ST.Payment]:
    """The output `Wallet.build_spend` creates for a meta-address recipient, over `chain`."""
    meta = meta_of(recipient, index)
    payment = ST.make_payment(meta, PARAMETERS)
    note = Output(key=payment.public, value=value, hint=payment.hint)
    insert(chain, note)
    return note, payment


def meta_of(wallet_: Wallet, index: int = 0) -> ST.MetaAddress:
    return ST.MetaAddress.parse(wallet_.receiving_address(index), PARAMETERS)


def public_view(chain: C.Chain, identifiers=None) -> list[dict]:
    """Exactly what a third party holding the chain sees for each note."""
    items = chain.outputs.items() if identifiers is None else (
        (identifier, chain.outputs[identifier]) for identifier in identifiers
    )
    return [
        {
            "key": b"".join(ring.encode(poly, SMILE) for poly in note.key),
            "value": note.value,
            "hint": note.hint,
        }
        for _identifier, note in items
    ]


# ------------------------------------------------------------- the meta-address
def test_the_meta_address_round_trips_and_is_public_data_only():
    account = wallet(b"meta-address-test").accounts[0]
    meta = ST.MetaAddress.parse(account.receiving_address(), PARAMETERS)
    assert meta.spend_public == account.public, "the published spend key is A·k, the public key"
    assert meta.tag_image == ST.tag_image(account.secret, PARAMETERS)
    assert meta.view_public == account.view_public()
    assert meta.encode(PARAMETERS) == account.receiving_address()

    # The defect this module exists to fix: `radix_core...stealth.meta_address` puts the SECRET
    # spend key in the dict it calls a meta-address. Assert the secret is not in the published
    # bytes at all, so a regression is caught by the wire format rather than by review.
    secret_bytes = b"".join(ring.encode(poly, SMILE) for poly in account.secret)
    payload = account.receiving_address()
    # prefix + separator + format version
    meta_body_at = len(ST.META_PREFIXES[ST.DEFAULT_NETWORK]) + 2
    blob = A.decode_body(payload[meta_body_at : len(payload) - A.CHECKSUM_CHARS])
    assert secret_bytes not in blob
    assert secret_bytes not in account.receiving_address().encode("ascii")


def test_a_single_character_typo_in_a_meta_address_is_refused():
    address = wallet(b"meta-typo-test").receiving_address()
    positions = (5, 6, 7, len(address) // 2, len(address) - A.CHECKSUM_CHARS, len(address) - 1)
    for position in positions:
        original = address[position]
        replacement = "A" if original != "A" else "B"
        corrupted = address[:position] + replacement + address[position + 1 :]
        with pytest.raises(ST.StealthError):
            ST.MetaAddress.parse(corrupted, PARAMETERS)


def test_a_meta_address_is_length_and_version_strict():
    address = wallet(b"meta-length-test").receiving_address()
    assert address[len(ST.META_PREFIXES[ST.DEFAULT_NETWORK])] == ST.SEPARATOR, "separator after the prefix"
    assert address[len(ST.META_PREFIXES[ST.DEFAULT_NETWORK]) + 1] == str(ST.META_VERSION)
    with pytest.raises(ST.StealthError, match="exactly"):
        ST.MetaAddress.parse(address[:-1], PARAMETERS)
    with pytest.raises(ST.StealthError, match="exactly"):
        ST.MetaAddress.parse(address + "A", PARAMETERS)
    with pytest.raises(ST.StealthError, match="version"):
        version_at = len(ST.META_PREFIXES[ST.DEFAULT_NETWORK]) + 1
        ST.MetaAddress.parse(
            address[:version_at] + "9" + address[version_at + 1 :], PARAMETERS
        )


def test_a_foreign_network_meta_address_is_refused_by_name():
    account = wallet(b"meta-foreign-test").accounts[0]
    foreign = ST.MetaAddress(
        spend_public=account.public,
        tag_image=ST.tag_image(account.secret, PARAMETERS),
        view_public=account.view_public(),
        network="mainnet",
    ).encode(PARAMETERS)
    assert foreign.startswith("grmnm1")
    with pytest.raises(ST.StealthError, match="mainnet"):
        ST.MetaAddress.parse(foreign, PARAMETERS)
    assert not ST.is_meta_address(account.public_address)
    with pytest.raises(ST.StealthError, match="unknown network token"):
        ST.MetaAddress.parse(account.public_address, PARAMETERS)


def test_the_viewing_key_is_derived_from_the_wallet_seed():
    """A restored wallet must still find notes paid to it, or the derivation is not a backup."""
    phrase = M.new_phrase(128)
    first = Wallet.from_mnemonic(phrase, PARAMETERS)
    second = Wallet.from_mnemonic(phrase, PARAMETERS)
    assert [account.view_secret for account in first.accounts] == [
        account.view_secret for account in second.accounts
    ]
    assert [account.view_public() for account in first.accounts] == [
        account.view_public() for account in second.accounts
    ]
    other = Wallet.from_mnemonic(M.new_phrase(128), PARAMETERS)
    assert other.accounts[0].view_secret != first.accounts[0].view_secret

    chain = new_chain()
    pay(chain, first, 0, 500)
    restored = Wallet.from_mnemonic(phrase, PARAMETERS)
    assert restored.scan(chain) == 1
    assert restored.accounts[0].balance == 500


def test_a_plain_address_payment_still_works():
    """The pre-C-8 path is retained: an existing address and its funds must keep working."""
    recipient = wallet(b"legacy-compat-recipient")
    chain = new_chain()
    insert(chain, Output(key=recipient.accounts[0].public, value=120))
    assert recipient.scan(chain) == 1
    assert recipient.accounts[0].balance == 120
    assert recipient.last_scan_cost["plain"] == 1


# --------------------------------------------------------------- the payment
def test_every_payment_to_one_meta_address_is_fresh():
    recipient = wallet(b"fresh-payment-test")
    meta = meta_of(recipient)
    first = ST.make_payment(meta, PARAMETERS)
    second = ST.make_payment(meta, PARAMETERS)
    for field in ("public", "tag", "hint"):
        assert getattr(first, field) != getattr(second, field), field

    # The recipient can open both, and the construction binds the tag to the same witness: the
    # revealed tag is A'·p for the p the note key commits to.
    for payment in (first, second):
        shared = ST.open_hint(recipient.accounts[0].view_secret, payment.hint)
        assert shared is not None
        secret = ST.spend_secret(recipient.accounts[0].secret, shared, PARAMETERS)
        assert ST.claim(recipient.accounts[0].public, payment.public, shared, PARAMETERS)
        assert ST.tag_image(secret, PARAMETERS) == payment.tag


def test_the_sender_cannot_form_the_one_time_secret():
    """What the sender holds: the meta-address and the payment. What it must not hold: `k`."""
    recipient = wallet(b"sender-secret-test")
    meta = meta_of(recipient)
    payment = ST.make_payment(meta, PARAMETERS)
    assert payment.public != meta.spend_public
    # The only function that forms `p` takes the recipient's spend key as its first argument, and
    # the sender never has it.
    assert "account_secret" in inspect.signature(ST.spend_secret).parameters
    assert recipient.accounts[0].secret not in (payment.public, payment.tag)
    with pytest.raises(TypeError):
        ST.spend_secret(b"not a secret", payment.shared_secret, PARAMETERS)


# ---------------------------------------------------------------- detection
def test_two_payments_to_one_meta_address_are_found_by_the_recipient():
    recipient = wallet(b"detect-recipient")
    chain = new_chain()
    first, _ = pay(chain, recipient, 0, 100)
    second, _ = pay(chain, recipient, 0, 250)

    assert first.key != second.key
    assert recipient.scan(chain) == 2
    assert sorted(note.value for note in recipient.accounts[0].notes) == [100, 250]
    assert {note.key for note in recipient.accounts[0].notes} == {first.key, second.key}
    assert recipient.balance == 350


def test_a_wrong_view_key_detects_nothing():
    recipient = wallet(b"wrong-view-recipient")
    chain = new_chain()
    pay(chain, recipient, 0, 100)
    pay(chain, recipient, 0, 250)

    stranger = wallet(b"wrong-view-stranger")
    ring.reset_mul_count()
    assert stranger.scan(chain) == 0
    assert stranger.balance == 0
    assert ring.MUL_COUNT == 0, "a foreign viewing key must not cost lattice arithmetic"
    assert stranger.last_scan_cost["decapsulations"] == 2 * len(stranger.accounts)
    assert stranger.last_scan_cost["claim_checks"] == 0


def test_a_payment_to_another_address_is_not_detected():
    alice = wallet(b"other-address-bob")
    bob = wallet(b"other-address-carol")
    chain = new_chain()
    pay(chain, bob, 0, 500)
    pay(chain, alice, 0, 500)

    assert alice.scan(chain) == 1
    assert bob.scan(chain) == 1
    assert alice.accounts[0].notes[0].value == 500
    assert bob.accounts[0].notes[0].value == 500


def test_a_hostile_hint_cannot_inflate_a_balance_or_halt_the_scan():
    """Anyone who knows the published viewing key can seal a hint onto a note it creates.

    That must cost the recipient nothing but a check: the note is not ours, it is not counted, and
    the rejection is cached so a spammer cannot make every later scan pay a matrix-vector product.
    """
    recipient = wallet(b"hostile-hint-recipient")
    chain = new_chain()
    good, _ = pay(chain, recipient, 0, 100)

    # A note whose key the attacker chooses, with a hint that genuinely authenticates to the
    # recipient's viewing key: authentication of the hint is not authentication of ownership.
    forged = ST.make_payment(meta_of(recipient), PARAMETERS)
    attacker_key = tuple(ring.sample_uniform(random.Random(1)) for _ in range(4))
    insert(chain, Output(key=attacker_key, value=1_000_000, hint=forged.hint))

    assert recipient.scan(chain) == 1
    assert recipient.accounts[0].notes[0].key == good.key
    assert recipient.balance == 100

    ring.reset_mul_count()
    assert recipient.scan(chain) == 1
    assert ring.MUL_COUNT == 0
    assert recipient.last_scan_cost["claim_checks"] == 0
    assert recipient.last_scan_cost["decapsulations"] == 0
    assert recipient.last_scan_cost["cached"] == 2  # the good note and the rejected claim


def test_a_malformed_or_foreign_hint_is_skipped_rather_than_aborting_the_scan():
    recipient = wallet(b"malformed-hint-recipient")
    chain = new_chain()
    good, _ = pay(chain, recipient, 0, 77)
    some_key = tuple(ring.sample_uniform(random.Random(2)) for _ in range(4))
    insert(chain, Output(key=some_key, value=1, hint=b"short"))
    insert(chain, Output(key=some_key, value=2, hint=bytes(range(256)) * 4 + b"\x00" * 81))

    assert recipient.scan(chain) == 1
    assert recipient.balance == 77
    assert recipient.accounts[0].notes[0].key == good.key


# --------------------------------------------------------------- scan cost
def test_the_scan_cost_is_counted_per_output_and_per_wallet():
    """Exact counts, because a cost model that is not measured is a wish.

    Three hinted notes (two ours, one foreign) and five ordinary outputs, over a chain whose
    genesis already holds one note. The scan must:
    * decapsulate once per (hinted note, account) until it matches -- 1 for ours (account 0 is
      first), 4 for the foreign note -- and pay zero lattice arithmetic for the foreign one;
    * pay one ownership check (52 ring multiplications) and one tag (13) per note that is ours,
      once, and cache the result.
    """
    recipient = wallet(b"scan-cost-recipient")
    chain = new_chain()
    ours = [pay(chain, recipient, 0, value)[0] for value in (10, 20)]
    other = wallet(b"scan-cost-other")
    pay(chain, other, 0, 30)
    for fill in range(5):
        key = tuple(ring.sample_uniform(random.Random(100 + fill)) for _ in range(4))
        insert(chain, Output(key=key, value=fill + 1))

    ring.reset_mul_count()
    started = time.perf_counter()
    assert recipient.scan(chain) == 2
    elapsed = time.perf_counter() - started
    cost = recipient.last_scan_cost

    assert cost == {
        "outputs": 1 + 2 + 1 + 5,  # genesis note, two ours, one foreign, five ordinary
        "plain": 0,
        "hinted": 3,
        "decapsulations": 2 * 1 + 4,
        "claim_checks": 2,
        "cached": 0,
    }, cost
    assert ring.MUL_COUNT == 2 * (52 + 13), (
        "a scan must pay one matrix-vector product and one tag per *new* note, not per output"
    )
    assert elapsed < 60, f"the scan took {elapsed:.2f}s for 9 outputs"

    # The second scan is cached: no decapsulation, no ownership check, no lattice arithmetic.
    ring.reset_mul_count()
    started = time.perf_counter()
    assert recipient.scan(chain) == 2
    second = time.perf_counter() - started
    assert ring.MUL_COUNT == 0
    assert recipient.last_scan_cost["cached"] == 3
    assert recipient.last_scan_cost["decapsulations"] == 0
    assert recipient.last_scan_cost["claim_checks"] == 0
    assert second < elapsed, "a cached scan must be cheaper than the first"


# --------------------------------------------------- linkability, before and after
def _linked_by_key_reuse(records: list[dict]) -> int:
    """The pre-C-8 linkage: two payments to one address have identical on-chain keys."""
    linked = 0
    for index, first in enumerate(records):
        for second in records[index + 1 :]:
            if first["key"] == second["key"]:
                linked += 1
    return linked


def _linkable_with_the_address(records: list[dict], meta: ST.MetaAddress) -> int:
    """Public tests a third party can run when it knows the recipient's address.

    It can look for the address key itself, for repeated output keys, and (with one-time
    addressing) whether two hints are the same. It cannot open a hint without the viewing secret,
    so it cannot derive a one-time key: those are all the public tests there are, and this
    function is what makes "cannot tell they share a recipient" a measurement rather than a claim.
    """
    spend_key = b"".join(ring.encode(poly, SMILE) for poly in meta.spend_public)
    linked = 0
    for note in records:
        if note["key"] == spend_key:
            linked += 1  # this output pays the published address key itself
    for index, first in enumerate(records):
        for second in records[index + 1 :]:
            if first["key"] == second["key"]:
                linked += 1
            if first["hint"] and first["hint"] == second["hint"]:
                linked += 1  # a reused hint would batch the payments together
    return linked


def test_two_payments_to_one_address_are_linkable_before_and_not_after():
    sender = wallet(b"linkability-sender")
    recipient = wallet(b"linkability-recipient")

    # BEFORE: the pre-C-8 static payment. Both payments pay the same public key.
    before_chain = new_chain()
    before_ids = [
        insert(before_chain, Output(key=recipient.accounts[0].public, value=value))
        for value in (100, 250)
    ]
    before = public_view(before_chain, before_ids)
    assert len({record["key"] for record in before}) == 1, (
        "the fixture is wrong: the two static payments must share a key"
    )
    assert _linked_by_key_reuse(before) == 1
    assert _linkable_with_the_address(before, meta_of(recipient)) >= 2
    assert len({record["hint"] for record in before}) == 1  # no hints at all

    # AFTER: two payments to the same meta-address. Distinct keys, distinct hints.
    chain = new_chain()
    after_ids = [insert(chain, pay(chain, recipient, 0, value)[0]) for value in (100, 250)]
    after = public_view(chain, after_ids)
    assert len({record["key"] for record in after}) == 2
    assert len({record["hint"] for record in after if record["hint"]}) == 2
    assert _linked_by_key_reuse(after) == 0
    assert _linkable_with_the_address(after, meta_of(recipient)) == 0

    # And the recipient still finds both: private, not lost.
    assert recipient.scan(chain) == 2
    assert sorted(note.value for note in recipient.accounts[0].notes) == [100, 250]

    # The published address key never appears on chain: the payments are not "to" it.
    spend_key = b"".join(ring.encode(poly, SMILE) for poly in meta_of(recipient).spend_public)
    assert spend_key not in {record["key"] for record in after}
    assert sender.scan(chain) == 0, "the sender cannot detect the payments it made"


# --------------------------------------------------------------- recipient parsing
def test_the_wallet_types_the_recipient_before_paying():
    recipient = wallet(b"recipient-parse-test")
    own = wallet(b"recipient-parse-sender")
    meta = recipient.receiving_address()
    assert own.parse_recipient(meta).is_stealth
    plain = own.parse_recipient(recipient.accounts[0].public_address)
    assert plain.is_stealth is False and plain.public == recipient.accounts[0].public
    with pytest.raises(WalletError, match="checksum"):
        own.parse_recipient(meta[:-1] + ("A" if meta[-1] != "A" else "B"))
    with pytest.raises(WalletError, match="mainnet"):
        own.parse_recipient(
            recipient.accounts[0].public_address.replace(
                A.NETWORK_PREFIXES["testnet"], A.NETWORK_PREFIXES["mainnet"], 1
            )
        )


def test_the_accounts_published_address_is_the_meta_address():
    """`Account.address` is what a user shares; the node RPC shows it without knowing about C-8."""
    account = wallet(b"published-address-test").accounts[0]
    assert account.address == account.receiving_address()
    assert ST.is_meta_address(account.address)
    assert account.public_address != account.address
    assert account.public_address.startswith("gram1")
