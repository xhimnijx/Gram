"""Client-side operations built from the RPC primitive: deposit, withdraw, confirm.

These are the flows an application actually needs, expressed over the same public
routes the node exposes. They add no privileged path: every one of them is a
sequence of authenticated ``/rpc/v1`` calls a developer could write by hand.

Why a deposit flow is "verify an address and watch balances", not "derive an
address": deriving a wallet address needs the wallet's seed and lattice key
generation, which only the node has. An SDK that derived an address from a
recovery phrase would be handling the spending secret, which is exactly the design
the node exists to avoid. So the SDK:

1. reads the receive address the node publishes (``accounts()`` -> ``address``,
   a ``gramm1...`` meta-address),
2. **verifies** it locally (structure + 72-bit checksum) so a copy error is caught
   before it is shown or sent to anyone,
3. watches the account's balance until a payment lands.

A confirmation is a ``history`` entry with ``status == "confirmed"`` and
``confirmations`` at or above the requested depth. Pending means the transaction
is in the node's mempool; in a local development node nothing mines it until
``mine`` is called, which is why ``auto_mine`` exists here and is off by default.
"""

from __future__ import annotations

import time
from dataclasses import dataclass
from typing import Callable

from .client import RadixClient
from .errors import ConfirmationTimeout, DepositTimeout, OperationRejectedError
from .models import Account, HistoryEntry, SentTransaction
from .addresses import ValidatedAddress, verify_address

__all__ = [
    "Deposit",
    "Payment",
    "find_history_entry",
    "receive_address",
    "send_and_confirm",
    "verify_recipient",
    "wait_for_confirmation",
    "wait_for_deposit",
]


@dataclass(frozen=True, slots=True)
class Deposit:
    """A balance increase observed on a wallet account."""

    account: Account
    initial_balance: int
    balance: int

    @property
    def received(self) -> int:
        """Atoms received since the watch started."""
        return self.balance - self.initial_balance

    @property
    def address(self) -> ValidatedAddress:
        """The account's receive meta-address, verified locally."""
        return verify_address(self.account.address)


@dataclass(frozen=True, slots=True)
class Payment:
    """A sent transaction and the confirmed history entry for it."""

    sent: SentTransaction
    confirmed: HistoryEntry

    @property
    def amount(self) -> int:
        """Atoms sent (excluding the fee)."""
        return self.sent.amount

    @property
    def txid(self) -> str:
        """The full transaction id."""
        return self.confirmed.txid


def verify_recipient(address: str) -> ValidatedAddress:
    """Verify a payment target locally before spending anything.

    Accepts both formats the node accepts: a ``gramm1...`` meta-address (the
    recommended, one-time-addressed form) and a ``gram1...`` payment address.
    """
    return verify_address(address)


def receive_address(client: RadixClient, account_index: int = 0) -> Account:
    """The account to give to a payer, with its meta-address verified locally."""
    accounts = client.accounts()
    if not 0 <= int(account_index) < len(accounts):
        raise ValueError(
            f"there is no account {account_index}; this node's wallet has {len(accounts)}"
        )
    account = accounts[account_index]
    verify_address(account.address)
    return account


def find_history_entry(
    client: RadixClient,
    reference: str | SentTransaction,
    *,
    page_size: int = 200,
) -> HistoryEntry | None:
    """The newest history entry matching a short id, full id, or unique prefix.

    Searches the confirmed history and then the pending section on one page of
    ``page_size``. Returns ``None`` when the node does not know the transaction
    (yet, or perhaps ever, if it was never submitted).
    """
    if isinstance(reference, SentTransaction):
        reference = reference.id
    if not isinstance(reference, str) or not reference.strip():
        raise ValueError("a transaction reference must be a short id, full id or prefix")
    wanted = reference.strip().lower()
    for entry in client.history(limit=page_size):
        if entry.id.lower() == wanted or entry.txid.lower().startswith(wanted):
            return entry
    return None


def wait_for_confirmation(
    client: RadixClient,
    transaction: str | SentTransaction,
    *,
    min_confirmations: int = 1,
    timeout: float = 120.0,
    interval: float = 1.0,
    auto_mine: bool = False,
    mine_interval: float = 1.0,
) -> HistoryEntry:
    """Poll until ``transaction`` is confirmed to ``min_confirmations`` depth.

    Args:
        transaction: the short id ``send`` returned, or a full transaction id.
        min_confirmations: blocks on top of the transaction; 1 means "in a block".
        auto_mine: call ``POST /rpc/v1/mine`` while the transaction is still
            pending. Off by default: mining is the node operator's decision, and
            a client library silently producing blocks would be a surprising side
            effect. It exists because a local development node does not mine by
            itself and a quickstart must be able to finish.
        mine_interval: minimum seconds between ``mine`` attempts when auto-mining.

    Raises:
        ConfirmationTimeout: with ``last_entry`` set to the node's last view.
        OperationRejectedError: if the node refuses a ``mine`` for a reason other
            than an empty mempool.
    """
    deadline = time.monotonic() + float(timeout)
    last_entry: HistoryEntry | None = None
    last_mine = 0.0
    while True:
        entry = find_history_entry(client, transaction)
        if entry is not None:
            last_entry = entry
            if entry.confirmed and entry.confirmations >= int(min_confirmations):
                return entry
        if auto_mine and time.monotonic() - last_mine >= float(mine_interval):
            last_mine = time.monotonic()
            try:
                client.mine()
            except OperationRejectedError as error:
                if "nothing to mine" not in str(error):
                    raise
        if time.monotonic() >= deadline:
            state = "not seen" if last_entry is None else (
                f"{last_entry.status} with {last_entry.confirmations} confirmation(s)"
            )
            raise ConfirmationTimeout(
                f"transaction {_reference(transaction)} was not confirmed to "
                f"{min_confirmations} confirmation(s) within {timeout}s; the node's last "
                f"view: {state}",
                last_entry=last_entry,
            )
        time.sleep(max(0.0, min(float(interval), max(0.0, deadline - time.monotonic()))))


def send_and_confirm(
    client: RadixClient,
    to: str,
    amount: int,
    fee: int = 1,
    *,
    min_confirmations: int = 1,
    timeout: float = 180.0,
    interval: float = 1.0,
    auto_mine: bool = False,
    mine_interval: float = 1.0,
) -> Payment:
    """The withdrawal flow: verify, ask the node to sign/submit, wait for a block.

    This is the whole spend path an SDK legitimately offers. The signing happens on
    the node (see the module docstring for why); ``send`` is an RPC, not a local
    signature.
    """
    verify_address(to)
    sent = client.send(to, amount, fee)
    confirmed = wait_for_confirmation(
        client,
        sent,
        min_confirmations=min_confirmations,
        timeout=timeout,
        interval=interval,
        auto_mine=auto_mine,
        mine_interval=mine_interval,
    )
    return Payment(sent=sent, confirmed=confirmed)


def wait_for_deposit(
    client: RadixClient,
    account_index: int = 0,
    *,
    minimum_atoms: int = 1,
    since_balance: int | None = None,
    timeout: float = 300.0,
    interval: float = 2.0,
    on_poll: Callable[[Account], None] | None = None,
) -> Deposit:
    """Watch an account until its balance grows by ``minimum_atoms``.

    The deposit flow is a balance watch, not a per-address scan: amounts and ring
    contents are the only things the chain exposes, and the node's wallet is what
    knows which one-time notes belong to this wallet. ``accounts()`` is the node's
    scanned view, so it is the right primitive.

    Args:
        account_index: which wallet account is receiving (0 is the first).
        minimum_atoms: how much the balance must grow before returning.
        since_balance: baseline to compare against. Defaults to the balance at the
            first poll, so a deposit that already arrived is *not* counted again.
            Pass ``0`` to mean "wait until the balance is at least minimum_atoms".
        on_poll: optional callback after every poll, for progress display.
    """
    deadline = time.monotonic() + float(timeout)
    #: The balance the deposit is measured against: the caller's baseline, or the
    #: balance at the first poll (so a deposit that arrived before the watch is not
    #: counted twice).
    baseline: int | None = None if since_balance is None else int(since_balance)
    last_account: Account | None = None
    while True:
        accounts = client.accounts()
        if not 0 <= int(account_index) < len(accounts):
            raise ValueError(
                f"there is no account {account_index}; this node's wallet has {len(accounts)}"
            )
        account = accounts[account_index]
        last_account = account
        if baseline is None:
            baseline = account.balance
        if on_poll is not None:
            on_poll(account)
        if account.balance - baseline >= int(minimum_atoms):
            verify_address(account.address)
            return Deposit(
                account=account, initial_balance=baseline, balance=account.balance
            )
        if time.monotonic() >= deadline:
            raise DepositTimeout(
                f"account {account_index} did not receive {minimum_atoms} atom(s) within "
                f"{timeout}s; its balance is {account.balance} atom(s) over "
                f"{account.notes} note(s)",
                account=last_account,
            )
        time.sleep(max(0.0, min(float(interval), max(0.0, deadline - time.monotonic()))))


def _reference(transaction: str | SentTransaction) -> str:
    return transaction.id if isinstance(transaction, SentTransaction) else str(transaction)
