"""Test-session environment shared by every test module.

PLAN W-3 encrypted the wallet at rest: a persisted node writes ``wallet.keystore`` and needs a
passphrase to create, unlock or migrate it. Pytest cannot answer an interactive prompt, so the
suite exercises the **same unattended path a real automated testnet uses** -- there is no
plaintext or "no passphrase" test mode for it to fall back to.

That path is deliberately two-key (``radix_testnet/node.py``):
``RADIX_TESTNET_UNATTENDED=1`` says "I know this is less safe than a typed passphrase", and only
then is ``RADIX_WALLET_PASSPHRASE`` read. Both are set here, once, for the whole suite, so a
future reader can see exactly how the tests unlock their throwaway wallets and cannot mistake it
for a production default. The passphrase is a test fixture, never a wallet anyone owns.

Tests that exercise the refusals (no passphrase source, wrong passphrase, corrupt keystore,
migration) delete these variables with ``monkeypatch.delenv`` and construct their own ``Node``;
they do not need to modify this file.

See ``docs/RUNBOOKS.md`` section "W-3: encrypted wallet" for the operator-facing procedure.
"""

import os

#: Two-key opt-in for the unattended wallet unlock, mirroring the operator contract in
#: `radix_testnet/node.py`. `setdefault` so an operator running the suite inside a prepared
#: environment keeps their own values.
os.environ.setdefault("RADIX_TESTNET_UNATTENDED", "1")
os.environ.setdefault(
    "RADIX_WALLET_PASSPHRASE", "pytest-unattended-wallet-passphrase-not-a-secret"
)
