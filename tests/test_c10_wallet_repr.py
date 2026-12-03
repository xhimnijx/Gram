"""C-10 M6: wallet secrets must never appear in a default `repr`.

A `print(wallet)`, a `logging.debug("%r", account)`, a pytest assertion display or a crash-report wrapper
that formats an object currently writes the wallet seed, the BIP-39 recovery phrase and every account's
spend and viewing secrets in full. One such line is the whole wallet in a log or a support ticket, and the
O-3 byte scan cannot catch it because it only scans default-path files.

`OwnedNote.secret` and `_Detected.secret` already carry `repr=False`; these pin that the account and
wallet fields do too, so a later refactor cannot quietly undo it.
"""

from __future__ import annotations

import dataclasses
import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))

from radix_testnet import params as P  # noqa: E402
from radix_testnet.wallet import Account, Wallet  # noqa: E402

PHRASE = "abandon ability able about above absent absorb abstract absurd abuse access accident"
SEED = bytes(range(32))


def test_the_wallet_repr_does_not_carry_the_seed_or_the_phrase():
    wallet = Wallet(seed=SEED, parameters=P.parameters(), phrase=PHRASE)
    text = repr(wallet)
    assert PHRASE not in text, "the recovery phrase is in the wallet's repr"
    assert SEED.hex() not in text, "the raw seed is in the wallet's repr"
    assert repr(SEED) not in text, "the seed's repr is in the wallet's repr"


def test_the_account_repr_does_not_carry_the_spend_or_view_secret():
    parameters = P.parameters()
    secret = tuple((index,) * 128 for index in range(1, 5))
    public = tuple((index + 9,) * 128 for index in range(1, 5))  # deliberately NOT the secret
    view_secret = b"\x42" * 32
    account = Account(
        index=0,
        secret=secret,
        public=public,
        parameters=parameters,
        view_secret=view_secret,
    )
    text = repr(account)
    assert repr(secret) not in text, "the spend secret is in the account's repr"
    assert repr(view_secret) not in text, "the viewing secret is in the account's repr"
    assert view_secret.hex() not in text


def test_the_repr_suppression_is_on_the_fields_themselves():
    """Field-level, not `__repr__`-level: a subclass or a `dataclasses.asdict` user inherits it."""
    wallet_secrets = {"seed", "phrase"}
    account_secrets = {"secret", "view_secret"}
    for name in wallet_secrets:
        field = next(f for f in dataclasses.fields(Wallet) if f.name == name)
        assert field.repr is False, f"Wallet.{name} is back in the repr"
    for name in account_secrets:
        field = next(f for f in dataclasses.fields(Account) if f.name == name)
        assert field.repr is False, f"Account.{name} is back in the repr"
