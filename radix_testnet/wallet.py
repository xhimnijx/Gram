"""The spend model, corrected: per-note one-time keys are now what an address means.

Two facts force most of this design, and both come from the cryptography rather than from a
preference:

1. A ring signature hides *which* output it spends, so the chain cannot remove the
   spent output. It keeps every output and tracks spent **tags** instead.
2. The same-witness tag is `T = A' s`, a function of the *secret*, not of the note.
   So a keypair owns one tag, and any spend from that keypair burns it.

For a **static** key that means an account can be spent once and change must go to a different
account. That is exactly what per-key linkability means, and C-8 removes it: a payment to an
account's published meta-address now lands on a fresh one-time key `P = A·(k + XOF(S))`, whose
secret is `p = k + XOF(S)` (see `stealth.py`). Each received note therefore has its own secret and
its own tag, so **one account holds many independently spendable notes** instead of being burned
by the first spend. The old static path is kept working -- an account still has a plain
`public_address`, and paying it behaves exactly as before -- because a wallet must not orphan the
funds people already hold; but `address` is the meta-address now, so the address a user shares is
the private one.

W-5 adds the other half of that separation: a **watch-only wallet** (`WatchOnlyWallet`), exported
from a full wallet with `export_watch_only`. It holds the meta-address and the viewing key and
**not** the spend key, so it follows the chain's payments, reports exact spent/unspent notes and
balance, and cannot sign -- the exported object contains no spend secret at all, and every
spending entry point on it refuses by name. The scan needs no spend key and that is not a
shortcut: the ownership check uses the published `K`, and a received note's tag is
`T_K + A'·XOF(S)`, public arithmetic because tag images are additive (`stealth.received_tag`).
See `docs/W-5-VIEW-KEYS.md` for the capability boundary and the measured scan costs.

W-4 adds two things at the end of this module: the data-directory wrappers for an **OS-keystore**
copy of the passphrase (`wallet-passphrase.dpapi`, Windows DPAPI), and a **signing service**
(`SignerService`) with its client (`SignerClient`) and a per-wallet `Wallet.signer` seam. The
cryptography is why it is a process boundary: a SMILE proof needs the secret in memory while it is
generated. The client sends terms and receives the public wire transaction; it never receives the
secret and never falls back to signing locally. See `docs/W-4-OS-KEYSTORE-AND-SIGNER.md`.
"""

from __future__ import annotations

import bisect
import hashlib
import hmac
import ipaddress
import json
import os
import secrets
import socket
import stat
import struct
import threading
import time
from pathlib import Path

from radix_core.candidate_b.lattice import csprng
import random
from dataclasses import dataclass, field

from radix_core.candidate_b.lattice import ring, ring_signature as RS
from radix_core.candidate_b.lattice.params import SMILE, SmileParameters
from radix_core.candidate_b.lattice.spend import Output
from radix_core.providers import AeadNonceRegistry
from radix_core.wallet_keystore import (
    MAX_WALLET_PASSWORD_BYTES,
    OsKeystoreError,
    OsKeystoreUnavailable,
    WalletStoreError,
    load_passphrase_os_keystore,
    load_secret_file_v1,
    open_secret_v1,
    os_keystore_available,
    os_keystore_description,
    remove_passphrase_os_keystore,
    save_passphrase_os_keystore,
    save_secret_file_v1,
    seal_secret_v1,
)

from . import address as A
from . import chain as C
from . import mnemonic as M
from . import stealth as ST
from . import tagged as T
from .permissions import ensure_private_directory

#: The testnet prefix, without the separator. `A.address_of` writes the full versioned
#: format; this constant remains for display helpers such as `Account.short`.
ADDRESS_PREFIX = A.NETWORK_PREFIXES[A.DEFAULT_NETWORK]

#: Accounts a wallet derives eagerly, and the account the node's change/reward paths use.
#:
#: This is a *starting point*, not a limit: accounts are a function of the seed and an index
#: (see `_derive_account`), so `Wallet.extend` and `Wallet.discover` derive more from the same
#: seed when a scan needs them. That is what makes a wallet with a used index beyond this count
#: recoverable instead of lost.
ACCOUNTS = 4

#: BIP-44-style gap limit: stop deriving accounts after this many consecutive accounts with no
#: notes on the chain.
#:
#: The chain does not carry an account count, so "a run of unused accounts" is the only signal
#: that a wallet has seen all of its accounts. It is also the known limitation (PLAN W-6): a
#: wallet whose first used account is at index >= GAP_LIMIT is indistinguishable from an unused
#: wallet and is NOT found by an automatic scan. The user must say how deep to look with
#: `wallet --rescan --accounts N` / `wallet --restore ... --accounts N` (N > the highest index
#: ever used), which is documented in docs/RUNBOOKS.md section 7.9.
GAP_LIMIT = 4

#: The most accounts an automatic discovery pass will derive. A used account beyond this is not
#: found automatically (the scan reports that it stopped at the cap), and the user must raise
#: `--accounts` explicitly; deriving an account costs a lattice keygen (~0.25 s measured).
MAX_DISCOVERY_ACCOUNTS = 64

#: The hard cap on accounts a wallet will derive at all, so a typo like `--accounts 100000`
#: fails instead of spending hours deriving keys.
MAX_ACCOUNTS = 1024


class WalletError(ValueError):
    """A wallet could not do what was asked."""


def _rng_for(seed: bytes, index: int):
    """The stream a wallet account's keys are derived from.

    A CSPRNG, not `random.Random`. MT19937 recovers its whole state from 624 consecutive
    outputs and makes no unpredictability claim, so it is the wrong primitive for key
    material. The seed is still the account's position in the wallet, so derivation stays
    deterministic and recoverable from the mnemonic -- that is the requirement -- but the
    stream itself is cryptographic.
    """
    from radix_core.candidate_b.lattice import csprng

    digest = hashlib.sha3_256(b"radix/wallet/rng/v1" + seed + index.to_bytes(4, "little")).digest()
    return csprng.CipherRng(digest)


def _encode_body(blob: bytes) -> str:
    """Encode a key blob as canonical unpadded base64url.

    Delegates to `address.encode_body` so there is one encoder (C-9). The choice of
    base64url rather than hex still stands for the reason it was made: a lattice public
    key is 4 x 512 = 2048 bytes, and hex would be 4096 characters, which cannot fit in a
    QR code (byte mode tops out at 2953 bytes) while base64url is 2731.
    """
    try:
        return A.encode_body(blob)
    except A.AddressError as error:
        raise WalletError(str(error)) from None


def _decode_body(body: str) -> bytes:
    """Decode a canonical unpadded base64url key blob, or raise `WalletError`.

    Delegates to `address.decode_body`, which is strict: an inserted character that the
    stdlib would silently discard, or a non-canonical final character, is an error rather
    than a different key.
    """
    try:
        return A.decode_body(body)
    except A.AddressError as error:
        raise WalletError(str(error)) from None


def address_of(
    public: tuple, p: SmileParameters = SMILE, *, network: str = A.DEFAULT_NETWORK
) -> str:
    """The versioned, checksummed address for a public key (C-9).

    Delegates to `address.address_of`: network prefix, version byte, canonical base64url
    payload and a 72-bit checksum. `network` names the network to encode for; it defaults
    to this testnet.
    """
    try:
        return A.address_of(public, p, network=network)
    except A.AddressError as error:
        raise WalletError(str(error)) from None


def parse_address(
    address: str, p: SmileParameters = SMILE, *, network: str = A.DEFAULT_NETWORK
) -> tuple:
    """Validate a **plain** address and return its public key, or raise `WalletError`.

    Delegates to `address.parse_address`, which refuses an unknown network prefix, a
    *known* prefix from another network (naming both networks), any length other than
    the one the format defines, an unsupported version byte, and any address whose
    checksum does not match -- so a single mistyped character is caught here instead of
    decoding to a different key.

    A C-8 meta-address is not a plain address: it carries three keys and is parsed by
    `stealth.MetaAddress.parse`. `Wallet.parse_recipient` accepts either and is what the
    send path uses; this function stays the plain-address decoder so old callers keep
    exactly the validation they had.
    """
    try:
        return A.parse_address(address, p, network=network)
    except A.AddressError as error:
        raise WalletError(str(error)) from None


def tag_of(secret: tuple, parameters: RS.Parameters, p: SmileParameters | None = None) -> bytes:
    """The spend tag for one keypair: `A' s`, encoded."""
    sm = SMILE if p is None else p
    return b"".join(ring.encode(poly, sm) for poly in RS.tag_of(parameters, secret, sm))


@dataclass(frozen=True)
class OwnedNote:
    """One note this wallet can spend: the output, and the secret that opens it.

    `secret` is the account's spend key for a pre-C-8 (static) note, and the fresh one-time secret
    ``p = k + XOF(S)`` for a note paid to the account's meta-address. Keeping the secret per note
    is what lets one account hold and spend many notes: the tag is `A'·secret`, so each note burns
    its own tag rather than the account's.
    """

    output: Output
    secret: tuple = field(repr=False)
    account: int
    #: `A'·secret` encoded: the tag this spend reveals. Cached because a scan rebuilds the list.
    tag: bytes
    #: Position of this note's output in the chain's output order at the scan that found it:
    #: older notes have a smaller `order`. Coin selection uses it for a deterministic
    #: oldest-first tie-break (PLAN W-1); it is derived from the ledger, not persisted.
    order: int = 0

    @property
    def key(self) -> tuple:
        return self.output.key

    @property
    def value(self) -> int:
        return self.output.value

    @property
    def hint(self) -> bytes:
        return self.output.hint


@dataclass(frozen=True)
class CoinSelection:
    """The notes one spend will spend, and the change it returns (PLAN W-1).

    `notes` is in **input order: oldest first**, so the transaction's input order -- and with it
    the tag order and the signed message -- is a deterministic function of the ledger rather than
    of dictionary iteration. `total_in - amount - fee` is the change; zero means no change
    output. `source_account` is the account of the first (oldest) selected note: the account the
    change is paid to when the payment target is a meta-address, and the account the change rule
    cycles from otherwise.
    """

    notes: tuple[OwnedNote, ...]
    amount: int
    fee: int

    @property
    def total_in(self) -> int:
        return sum(note.value for note in self.notes)

    @property
    def change(self) -> int:
        return self.total_in - self.amount - self.fee

    @property
    def source_account(self) -> int:
        return self.notes[0].account

    @property
    def tags(self) -> tuple[bytes, ...]:
        return tuple(note.tag for note in self.notes)

    def describe(self) -> str:
        """One line for an operator: what is spent, what is paid, what comes back."""
        inputs = " + ".join(str(note.value) for note in self.notes)
        return (
            f"{len(self.notes)} input(s) {inputs} atoms (oldest first), "
            f"amount {self.amount}, fee {self.fee}, change {self.change}"
        )



@dataclass(frozen=True)
class Recipient:
    """A validated payment target: either a C-8 meta-address or a pre-C-8 plain address.

    Exactly one of `meta` and `public` is set. The two paths are kept distinct rather than
    unified because they promise different things: a meta-address payment is unlinkable on chain,
    a plain-address payment is exactly what this wallet did before C-8 and is retained so that
    existing addresses and funds keep working.
    """

    text: str
    meta: ST.MetaAddress | None = None
    public: tuple | None = None

    @property
    def is_stealth(self) -> bool:
        return self.meta is not None


@dataclass(frozen=True)
class _Detected:
    """A hint that authenticated to one account, and the one-time secret it opens."""

    secret: tuple = field(repr=False)
    account: int
    tag: bytes


@dataclass
class Account:
    """One keypair: a meta-address, a viewing key, and the notes it can spend."""

    index: int
    #: C-10 M6: never in a repr. A debug print or a crash report must not be able to write a spend
    #: secret into a log, and `OwnedNote.secret`/`_Detected.secret` already carry `repr=False`.
    secret: tuple = field(repr=False)
    public: tuple
    parameters: RS.Parameters
    #: The FIPS 203 seed of the viewing keypair. Scanning needs it; it is derived from the wallet
    #: seed (see `stealth.derive_view_secret`) so a wallet restored from its phrase still finds
    #: its notes. The viewing key cannot spend anything on its own. `repr=False` for the same reason.
    view_secret: bytes = field(default=b"", repr=False)
    notes: list[OwnedNote] = field(default_factory=list)
    _view_public: bytes | None = field(default=None, repr=False, compare=False)
    _meta: ST.MetaAddress | None = field(default=None, repr=False, compare=False)
    _meta_address: str | None = field(default=None, repr=False, compare=False)
    _tag: bytes | None = field(default=None, repr=False, compare=False)
    #: The derived ML-KEM decapsulation key (`stealth.decapsulation_key`), cached because a scan
    #: uses it once per (hinted output, account). Deriving it from `view_secret` on every call was
    #: 71% of the hint filter's cost: 0.155 ms of a 0.221 ms filter, measured in
    #: `tests/bench_watch_only_scan.py`. Holding it is the same capability as holding
    #: `view_secret`, which the account already does.
    _view_key: object | None = field(default=None, repr=False, compare=False)

    def tag(self) -> bytes:
        """This account's static spend tag `A'·k`, derived once (~32 ms) and cached.

        Only the pre-C-8 notes use it; a one-time note has its own tag. It is cached because the
        tag is a function of the key, not of the note, and a scan used to recompute it per note.
        """
        if self._tag is None:
            self._tag = tag_of(self.secret, self.parameters)
        return self._tag

    def view_key(self):
        """The account's ML-KEM-768 decapsulation key, derived once and cached.

        The scan passes this to `stealth.open_hint_with_key`; the one-shot
        `stealth.open_hint(view_secret, hint)` spells `decapsulation_key(view_secret)` on every
        call, which is correct but costs 0.155 ms per hinted output per account.
        """
        if self._view_key is None:
            self._view_key = ST.decapsulation_key(self.view_secret)
        return self._view_key

    def view_public(self) -> bytes:
        """The ML-KEM-768 viewing public key, derived on first use (~14 ms) and cached."""
        if self._view_public is None:
            self._view_public = ST.view_public_key(self.view_secret)
        return self._view_public

    def watch_key(self) -> ST.WatchKey:
        """Export this account's **viewing capability** as a `stealth.WatchKey` (W-5).

        The export is one-way by construction: a `WatchKey` holds the meta-address (public) and
        the viewing secret, and has no field for `secret`, the wallet seed, or the one-time secret
        `p`. There is no `Wallet.from_watch_only`. The spend key does not leave this account.
        """
        return ST.WatchKey(
            meta=self.meta(), view_secret=self.view_secret, index=self.index
        )

    def meta(self) -> ST.MetaAddress:
        """The parsed meta-address, built on first use and cached."""
        if self._meta is None:
            self._meta = ST.meta_for(
                self.secret,
                self.view_public(),
                self.parameters,
                spend_public=self.public,
            )
        return self._meta

    def receiving_address(self) -> str:
        """The address to publish: a one-time-addressing meta-address (C-8)."""
        if self._meta_address is None:
            self._meta_address = self.meta().encode(self.parameters)
        return self._meta_address

    @property
    def address(self) -> str:
        """The primary address, which is the **private** one: a meta-address.

        Before C-8 this returned the plain public-key encoding, so publishing an address handed
        every payer a stable identifier to link payments by. The plain form is still available as
        `public_address` for compatibility, and paying it still works, but it is the pre-C-8 path.
        """
        return self.receiving_address()

    @property
    def public_address(self) -> str:
        """The pre-C-8 address for this keypair: the bare public key, and linkable by design."""
        return address_of(self.public)

    @property
    def short(self) -> str:
        return f"{ADDRESS_PREFIX}1{hashlib.sha256(self.address.encode()).hexdigest()[:16]}"

    @property
    def balance(self) -> int:
        return sum(note.value for note in self.notes)


def _derive_account(seed: bytes, index: int, parameters: RS.Parameters) -> Account:
    """Account `index` of the wallet whose seed this is: the one place account keys are derived.

    Accounts are a function of `(seed, index)`, which is what lets a restore derive account 7
    when it has no idea account 7 was ever used. `__post_init__`, `extend` and `discover` all go
    through here so a hand-derived account can never disagree with a scanned one.
    """
    secret, public = RS.keygen(parameters, _rng_for(seed, index))
    return Account(
        index=index,
        secret=secret,
        public=public,
        parameters=parameters,
        # Cheap (a SHAKE expansion); the ML-KEM public key it implies is derived lazily,
        # because most wallets never look at it and its derivation costs about 14 ms.
        view_secret=ST.derive_view_secret(seed, index),
    )


def fingerprint_of(seed: bytes) -> str:
    """The short, non-secret identifier of a wallet seed.

    Factored out of `Wallet.fingerprint` because a restore preflight must identify the
    *existing* wallet without deriving four lattice keygens (~1 s) just to compare names.
    """
    digest = hashlib.sha256(b"radix/wallet/fingerprint" + seed).digest()
    return digest[:4].hex()


@dataclass(frozen=True)
class RescanResult:
    """What one scan of the chain found, including evidence it found nothing.

    A restore must be able to say "0 notes, balance 0" as a *result*; returning a bare count
    would make a wrong phrase look exactly like a successful restore of an empty wallet. The
    spent count matters too: a wallet that sent its notes away still owns that history, and a
    restore that finds only spent notes is a successful restore, not an empty one.
    """

    #: Outputs scanned. Every output is examined; a scan is not pruned.
    outputs: int
    #: Notes this wallet can still spend.
    unspent_notes: int
    #: Notes whose spend tag is already on chain: owned, but not spendable.
    spent_notes: int
    balance: int
    #: Unspent note count per account index, in account order.
    per_account: tuple[int, ...] = ()

    @property
    def notes_found(self) -> int:
        """Every note these keys ever received on this chain, spent or not."""
        return self.unspent_notes + self.spent_notes

    @property
    def found_anything(self) -> bool:
        return self.notes_found > 0

    def describe(self) -> str:
        """One line for an operator: what was found, and what is spendable now."""
        if not self.found_anything:
            return f"0 notes found, balance 0 (scanned {self.outputs} output(s))"
        return (
            f"{self.notes_found} note(s) found ({self.unspent_notes} unspent, "
            f"{self.spent_notes} already spent), balance {self.balance}"
        )


@dataclass(frozen=True)
class DiscoveryResult:
    """The accounts a rescan derived, and why it stopped deriving more.

    `stopped_at_gap` is the honest statement of the gap-limit limitation: if it is False the
    scan hit `MAX_DISCOVERY_ACCOUNTS`, and a used account beyond that was not looked for. If it
    is True, the scan stopped after `gap_limit` consecutive unused accounts -- the normal case,
    and the case in which an account used beyond the gap is missed (documented in RUNBOOKS 7.9).
    """

    #: Accounts the wallet now holds after discovery.
    accounts: int
    #: Account indices with at least one note on the chain (spent or not).
    used: tuple[int, ...]
    gap_limit: int
    #: True when the stop was the gap limit; False when the scan cap was reached first.
    stopped_at_gap: bool

    @property
    def last_used(self) -> int | None:
        return self.used[-1] if self.used else None

    def describe(self) -> str:
        """One line for an operator, naming the limit that decided where to stop."""
        if self.stopped_at_gap:
            stopped = f"gap limit {self.gap_limit}"
        else:
            stopped = (
                f"stopped at the {self.accounts}-account scan cap (gap limit "
                f"{self.gap_limit} not reached) -- raise --accounts to look deeper"
            )
        if not self.used:
            return f"{self.accounts} account(s) derived, none with notes ({stopped})"
        used = ", ".join(str(index) for index in self.used)
        return (
            f"{self.accounts} account(s) derived, used indices {used} "
            f"(highest {self.used[-1]}, {stopped})"
        )


@dataclass
class Wallet:
    """A seed, a set of accounts, and the notes each account can spend.

    The seed comes from a mnemonic phrase (see `mnemonic.py`), so a wallet is
    portable: the same twelve words rebuild the same four accounts on any device.
    """

    #: C-10 M6: never in a repr -- the seed reconstructs every account key.
    seed: bytes = field(repr=False)
    parameters: RS.Parameters
    accounts: list[Account] = field(default_factory=list)
    #: The phrase this wallet came from, when it came from one. The bare BIP-39 words: the
    #: derivation version is `version`, because the phrase alone cannot say which derivation
    #: produced the seed (`mnemonic.format_wallet_file` records the pair in a file).
    #: C-10 M6: the recovery phrase is the wallet, so it is never in a repr.
    phrase: str | None = field(default=None, repr=False)
    #: Which derivation produced the seed; bumping it keeps old phrases working.
    version: str = "v1"
    #: Hints already resolved, keyed by output id: the `_Detected` record, or None for a hint that
    #: authenticated but was not ours. Caching the negative result is what stops a payer that knows
    #: the published viewing key from making every scan pay an ownership check.
    _detected: dict = field(default_factory=dict, repr=False)
    #: Counters from the most recent `scan`. Measured costs, not estimates.
    last_scan_cost: dict = field(default_factory=dict, repr=False)
    #: PLAN W-4: when set, spending is **delegated** to a signing service in another process
    #: (`SignerClient`, see "signing outside this process" at the end of this module). The
    #: wallet still scans and reports its own view; only the proof is produced elsewhere. This
    #: is on the wallet object, not a module global, so two wallets in one process cannot
    #: silently share one signing identity.
    signer: "SignerClient | None" = field(default=None, repr=False, compare=False)

    # NOTE (W-6): `generate`, `from_mnemonic`, `fingerprint`, `__post_init__` and the fields above
    # are the wallet lifecycle and are owned by W-3 (encrypted keystore); W-6 adds methods only.
    # A restore that needs a wallet for a specific derivation version constructs it directly with
    # `Wallet(seed=M.wallet_seed(words, version), parameters=..., phrase=words, version=version)`.

    @classmethod
    def generate(cls, parameters: RS.Parameters, strength: int = 128) -> "Wallet":
        """A fresh wallet from the operating system's CSPRNG."""
        phrase = M.new_phrase(strength)
        return cls(
            seed=M.wallet_seed(phrase),
            parameters=parameters,
            phrase=phrase,
        )

    @classmethod
    def from_mnemonic(
        cls, phrase: str, parameters: RS.Parameters, version: str = "v1"
    ) -> "Wallet":
        """Rebuild a wallet from a phrase. Raises `MnemonicError` if it is corrupt."""
        cleaned = M.normalise(phrase)
        # Raises on a bad checksum before any key derivation happens.
        M.to_entropy(cleaned)
        return cls(
            seed=M.wallet_seed(cleaned, version),
            parameters=parameters,
            phrase=cleaned,
            version=version,
        )

    @property
    def fingerprint(self) -> str:
        """A short, non-secret identifier for this wallet.

        Two devices showing the same fingerprint hold the same wallet. It is derived
        from the seed with a separate domain tag, so it reveals nothing usable.
        """
        digest = hashlib.sha256(b"radix/wallet/fingerprint" + self.seed).digest()
        return digest[:4].hex()

    def __post_init__(self) -> None:
        if not self.accounts:
            for index in range(ACCOUNTS):
                secret, public = RS.keygen(self.parameters, _rng_for(self.seed, index))
                self.accounts.append(
                    Account(
                        index=index,
                        secret=secret,
                        public=public,
                        parameters=self.parameters,
                        # Cheap (a SHAKE expansion); the ML-KEM public key it implies is derived
                        # lazily, because most wallets never look at it and its derivation costs
                        # about 14 ms.
                        view_secret=ST.derive_view_secret(self.seed, index),
                    )
                )

    # ------------------------------------------------------------- accounts
    def extend(self, count: int) -> int:
        """Derive accounts until the wallet holds at least `count`, and return the new count.

        Accounts are deterministic from the seed and their index, so extending an existing
        wallet is safe: an account it already holds is never re-derived or replaced.
        """
        try:
            count = int(count)
        except (TypeError, ValueError):
            raise WalletError(f"an account count must be an integer, not {count!r}") from None
        if count < 0:
            raise WalletError("an account count cannot be negative")
        if count > MAX_ACCOUNTS:
            raise WalletError(
                f"a wallet derives at most {MAX_ACCOUNTS} accounts; {count} was requested"
            )
        while len(self.accounts) < count:
            self._add_account()
        return len(self.accounts)

    def _add_account(self) -> Account:
        """Derive the next account and drop scan cache entries that its existence invalidates."""
        account = _derive_account(self.seed, len(self.accounts), self.parameters)
        self.accounts.append(account)
        # A cached "not ours" was a statement about the accounts that existed when it was made.
        # The new account can own a note that was rejected then, so drop the negative entries and
        # keep the positive ones (a hint has at most one owning account, whose identity is fixed).
        self._detected = {
            identifier: seen for identifier, seen in self._detected.items() if seen is not None
        }
        return account

    def discover(
        self,
        chain,
        *,
        gap_limit: int = GAP_LIMIT,
        minimum_accounts: int = ACCOUNTS,
        max_accounts: int = MAX_DISCOVERY_ACCOUNTS,
    ) -> DiscoveryResult:
        """Derive accounts until `gap_limit` consecutive ones have no notes on `chain`.

        The gap limit is the only signal a restore has for "there are no more accounts": the
        chain carries no account count, so a used account beyond a run of `gap_limit` unused ones
        cannot be distinguished from an unused wallet. `minimum_accounts` lets the operator force
        a deeper scan (`wallet --accounts N`) when they know an index was used; the report says
        which limit stopped the scan so "not found" cannot be mistaken for "not looked for".
        """
        if gap_limit < 1:
            raise WalletError("the gap limit must be at least 1")
        if minimum_accounts < 1:
            raise WalletError("a wallet must derive at least one account")
        if minimum_accounts > max_accounts:
            # An explicit --accounts request is authoritative: honour it even past the automatic cap.
            max_accounts = minimum_accounts
        if max_accounts > MAX_ACCOUNTS:
            raise WalletError(
                f"a scan derives at most {MAX_ACCOUNTS} accounts; {max_accounts} was requested"
            )
        self.extend(minimum_accounts)

        used: list[int] = []
        consecutive_unused = 0
        index = 0
        while True:
            if index >= len(self.accounts):
                if len(self.accounts) >= max_accounts:
                    return DiscoveryResult(
                        accounts=len(self.accounts),
                        used=tuple(used),
                        gap_limit=gap_limit,
                        stopped_at_gap=False,
                    )
                self._add_account()
            account = self.accounts[index]
            if self._account_has_note(chain, account):
                used.append(index)
                consecutive_unused = 0
            else:
                consecutive_unused += 1
            index += 1
            if consecutive_unused >= gap_limit and index >= minimum_accounts:
                return DiscoveryResult(
                    accounts=len(self.accounts),
                    used=tuple(used),
                    gap_limit=gap_limit,
                    stopped_at_gap=True,
                )

    def _account_has_note(self, chain, account: Account) -> bool:
        """Whether `account` owns any note on `chain`, spent or not (no scan-cache use).

        Used by discovery for accounts that were not in the wallet when the cache was built, so
        it deliberately does not consult `_detected`; the full scan that follows discovery
        rebuilds the cache and the note lists.
        """
        for note in chain.outputs.values():
            if note.hint:
                shared = ST.open_hint_with_key(account.view_key(), note.hint)
                if shared is None:
                    continue
                if ST.claim(account.public, note.key, shared, self.parameters):
                    return True
            elif note.key == account.public:
                return True
        return False

    # ------------------------------------------------------------- addressing
    def receiving_address(self, index: int = 0) -> str:
        """The meta-address to publish for account `index` (C-8)."""
        if not 0 <= index < len(self.accounts):
            raise WalletError(f"there is no account {index}; this wallet has {len(self.accounts)}")
        return self.accounts[index].receiving_address()

    def meta_address(self, index: int = 0) -> ST.MetaAddress:
        """The parsed meta-address for account `index`, for code that needs the components."""
        if not 0 <= index < len(self.accounts):
            raise WalletError(f"there is no account {index}; this wallet has {len(self.accounts)}")
        return self.accounts[index].meta()

    def _account_index(self, index: int) -> int:
        """Validate an account index, naming the range; used by the W-5 export methods."""
        if type(index) is not int or not 0 <= index < len(self.accounts):
            raise WalletError(
                f"there is no account {index!r}; this wallet has {len(self.accounts)}"
            )
        return index

    # ------------------------------------------------------- watch-only export (W-5)
    def export_watch_key(self, index: int = 0) -> ST.WatchKey:
        """Export account `index`'s viewing capability: meta-address plus viewing secret.

        This is the one-way export W-5 needs. The result can find and report this account's
        payments and cannot sign anything; it holds no field for the spend key, the one-time
        secret, or the seed, and there is no path back to a `Wallet`. See
        `stealth.WatchKey` for exactly what the exported pair reveals, and
        `Wallet.export_watch_only` for the wallet that holds several of them.
        """
        return self.accounts[self._account_index(index)].watch_key()

    def export_watch_only(self, indices=None) -> "WatchOnlyWallet":
        """Export a watch-only wallet over these accounts (`indices`, default all of them).

        The account **set is fixed at export time**, and that is forced rather than chosen: a
        watch-only wallet cannot derive an account it was not given, because deriving one needs
        the seed and it holds only the view key. The per-account indices are preserved, so a
        report from the watch-only wallet lines up with the full wallet's `accounts` output even
        when only some accounts were delegated.

        The returned object is a `WatchOnlyWallet`: scanning and reporting work, and every
        signing entry point (`build_spend`, `build_replacement`, `cancel_spend`) raises. It is a
        separate type, not a `Wallet` with a flag, so nothing about it can be made to sign by
        choosing a different method name.
        """
        if indices is None:
            indices = range(len(self.accounts))
        try:
            selected = tuple(indices)
        except TypeError:
            raise WalletError(
                f"the accounts to export must be a sequence, not {indices!r}"
            ) from None
        if not selected:
            raise WalletError("a watch-only wallet needs at least one account; export at least one")
        return WatchOnlyWallet.from_watch_keys(
            tuple(self.export_watch_key(index) for index in selected), self.parameters
        )

    def parse_recipient(self, recipient: str) -> Recipient:
        """Classify and validate a payment target before any expensive work happens.

        A meta-address is checked end to end (network token, length, version, checksum, key
        encodings); a plain address is checked by `address.parse_address`. Both are validated
        *before* the ring is built and before the prover runs, which is what makes a mistyped
        recipient a fast refusal instead of a minute of signing followed by a failed send.
        """
        if ST.is_meta_address(recipient):
            try:
                return Recipient(text=recipient, meta=ST.MetaAddress.parse(recipient, self.parameters))
            except ST.StealthError as error:
                raise WalletError(str(error)) from None
        if not isinstance(recipient, str):
            raise WalletError(f"a recipient must be a string, not {type(recipient).__name__}")
        return Recipient(text=recipient, public=parse_address(recipient))

    # ---------------------------------------------------------------- notes
    def scan(self, chain) -> int:
        """Refresh notes from the chain, including one-time-addressed notes (C-8).

        A pre-C-8 note is ours when its key equals an account's public key. A C-8 note is ours when
        the hint sealed into it opens under our viewing key **and** the note key is the one-time
        key that hint derives from us (`stealth.claim`).

        The cost is measured, not estimated, and left in `last_scan_cost`:

        * a note with no hint: one tuple comparison;
        * a hinted note, per account: one ML-KEM-768 decapsulation plus one AES-GCM open
          (~0.07 ms with the account's cached decapsulation key; W-5 removed a 0.155 ms
          seed-to-key re-derivation from the inner loop) -- the cheap filter a foreign viewing
          key fails;
        * a hinted note that authenticates: one ownership check (a matrix-vector product,
          ~135 ms) plus one tag (~33 ms), cached by output id, so a wallet pays it once per note
          it has seen rather than once per scan.

        No proof is produced or verified by a scan, and no ring multiplication happens for a note
        that is not ours.

        Returns the number of **unspent** notes found, as before. `rescan` runs the same scan and
        returns the counts a restore must report, including "0 notes found".
        """
        return self._scan(chain).unspent_notes

    def rescan(self, chain) -> RescanResult:
        """Scan the chain and return what was found, including evidence that nothing was.

        `scan` answers "what can I spend now"; a restore has to answer "did this phrase open the
        wallet this chain paid", and "0" must be a reportable result rather than an empty list.
        This runs exactly one scan -- it is the same work `scan` does -- and records the spent
        notes too, because a wallet that already spent its notes still belongs to this chain.
        """
        return self._scan(chain)

    def _scan(self, chain) -> RescanResult:
        """The one scan implementation behind `scan` and `rescan`."""
        spent = chain.spent_tags
        for account in self.accounts:
            account.notes = []
        cost = {
            "outputs": 0,
            "plain": 0,
            "hinted": 0,
            "decapsulations": 0,
            "claim_checks": 0,
            "cached": 0,
        }
        outputs = 0
        unspent = 0
        spent_notes = 0
        per_account = [0] * len(self.accounts)
        for order, (identifier, note) in enumerate(chain.outputs.items()):
            outputs += 1
            cost["outputs"] += 1
            if note.hint:
                cost["hinted"] += 1
                owned = self._open_hint_note(identifier, note, spent, cost, order)
                if owned is not None:
                    self.accounts[owned.account].notes.append(owned)
                    per_account[owned.account] += 1
                    unspent += 1
                elif self._detected.get(identifier) is not None:
                    # The hint opened for this wallet but its tag is already spent: owned
                    # history, not a live note. A restore counts it; `scan` does not return it.
                    spent_notes += 1
                continue
            for account in self.accounts:
                if note.key != account.public:
                    continue
                # `A'·k` is derived on the first matching note and cached on the account: the
                # tag is a function of the key, not of the note.
                tag = account.tag()
                if tag not in spent:
                    account.notes.append(
                        OwnedNote(
                            output=note,
                            secret=account.secret,
                            account=account.index,
                            tag=tag,
                            order=order,
                        )
                    )
                    per_account[account.index] += 1
                    unspent += 1
                    cost["plain"] += 1
                else:
                    spent_notes += 1
                break
        self.last_scan_cost = cost
        return RescanResult(
            outputs=outputs,
            unspent_notes=unspent,
            spent_notes=spent_notes,
            balance=sum(account.balance for account in self.accounts),
            per_account=tuple(per_account),
        )

    def _open_hint_note(
        self, identifier: bytes, note: Output, spent, cost: dict, order: int = 0
    ) -> OwnedNote | None:
        """Resolve one hinted note to an owned note, or `None`. Uses and fills the cache."""
        if identifier in self._detected:
            cost["cached"] += 1
            cached = self._detected[identifier]
            if cached is None or cached.tag in spent:
                return None
            return OwnedNote(
                output=note,
                secret=cached.secret,
                account=cached.account,
                tag=cached.tag,
                order=order,
            )
        for account in self.accounts:
            shared = ST.open_hint_with_key(account.view_key(), note.hint)
            cost["decapsulations"] += 1
            if shared is None:
                continue
            cost["claim_checks"] += 1
            if not ST.claim(account.public, note.key, shared, self.parameters):
                # The hint authenticated but does not open this note: a hostile claim. Cache the
                # rejection so the matrix-vector product is not paid again on the next scan.
                self._detected[identifier] = None
                return None
            secret = ST.spend_secret(account.secret, shared, self.parameters)
            tag = tag_of(secret, self.parameters)
            self._detected[identifier] = _Detected(
                secret=secret, account=account.index, tag=tag
            )
            if tag in spent:
                return None
            return OwnedNote(
                output=note, secret=secret, account=account.index, tag=tag, order=order
            )
        # The hint was not sealed to any of this wallet's viewing keys.
        self._detected[identifier] = None
        return None

    @property
    def balance(self) -> int:
        return sum(account.balance for account in self.accounts)

    # ------------------------------------------------------- coin selection (W-1)
    #
    # PLAN W-1: a wallet that can only spend one note cannot pay more than its largest note and
    # cannot consolidate. The chain accepts several inputs in one transaction -- one ring, one
    # tag and one proof per input -- bounded by the per-transaction proof budget
    # (`chain.max_inputs`: two at this revision, since a proof is 22,528 bytes and the budget is
    # 65,536). Selection therefore chooses at most two notes and must be *deterministic*, or two
    # wallets holding the same notes would build different transactions from the same request.

    @staticmethod
    def _check_amount_and_fee(amount: int, fee: int) -> None:
        """Fast refusal for amounts the value rules cannot represent, before any proof work.

        Amounts are bounded exactly as the chain bounds them (PLAN P0-1): an output value is in
        `[0, MAX_ATOM)` and a fee in `[0, MAX_ATOM)`. The wallet uses the same constants so a
        request that cannot become a valid transaction is refused in milliseconds instead of
        after a proof.
        """
        if type(amount) is not int or type(fee) is not int:
            raise WalletError(
                f"the amount and the fee must be integers, not {type(amount).__name__} and "
                f"{type(fee).__name__}"
            )
        if amount <= 0:
            raise WalletError("the amount must be positive")
        if fee < 0:
            raise WalletError("the fee cannot be negative")
        if amount >= C.MAX_ATOM:
            raise WalletError(
                f"the amount {amount} is outside the range a note can hold "
                f"(0 <= value < {C.MAX_ATOM}); the value binding is only sound below q/2"
            )
        if fee >= C.MAX_ATOM:
            raise WalletError(
                f"the fee {fee} is outside the range the chain accepts (0 <= fee < {C.MAX_ATOM})"
            )

    def _spendable_notes(self) -> list[OwnedNote]:
        """Every unspent note, oldest first, with a shared tag collapsed to one claimable note.

        Order is `OwnedNote.order`, the position of the note's output in the chain, so "oldest"
        is a property of the ledger rather than of account iteration.

        At most one note per tag may be used. The tag is per key, the chain refuses a transaction
        that publishes one tag twice, and once that tag is spent no other note under the same
        key can ever be claimed -- so spending a key can only ever bring in one of its notes. The
        note kept is the **largest** under the tag, because that is the value a spend of that key
        can declare; the smaller ones are lost either way (a pre-C-8 static key paid more than
        once is the only way this case arises).
        """
        candidates = [note for account in self.accounts for note in account.notes]
        candidates.sort(key=lambda note: note.order)
        by_tag: dict[bytes, OwnedNote] = {}
        for note in candidates:
            held = by_tag.get(note.tag)
            if held is None or note.value > held.value:
                by_tag[note.tag] = note
        return [note for note in candidates if by_tag[note.tag] is note]

    @staticmethod
    def _cheapest_pair(candidates: list[OwnedNote], target: int):
        """The two-note combination with the least change; ties to the older pair.

        `candidates` are sorted by value and, within equal value, by age, and `bisect` finds the
        smallest note that completes each candidate -- O(n log n), because a wallet with many
        notes must not pay a quadratic selection cost. The tie-break is
        `(change, older order, newer order)`, so equal-change pairs are decided by ledger order
        and the result does not depend on dictionary iteration.
        """
        ordered = sorted(candidates, key=lambda note: (note.value, note.order))
        values = [note.value for note in ordered]
        best = None
        best_key = None
        for first in ordered:
            need = target - first.value
            if need <= 0:
                # A single note covers the target: `select_notes` would have taken it already.
                continue
            position = bisect.bisect_left(values, need)
            if position < len(ordered) and ordered[position] is first:
                position += 1
            if position >= len(ordered):
                continue
            second = ordered[position]
            older, newer = sorted((first.order, second.order))
            key = (first.value + second.value - target, older, newer)
            if best_key is None or key < best_key:
                best_key = key
                best = (first, second)
        return best

    def select_notes(self, amount: int, fee: int) -> CoinSelection:
        """Choose the notes a spend of ``amount + fee`` should spend (PLAN W-1).

        The policy, in order, over the spendable notes (unspent, at most one per tag):

        1. **One note that matches the target exactly** -- fewest inputs, no change output.
           Among several, the oldest.
        2. **The smallest single note that covers the target** -- one input, least change; ties
           the older note. A single covering note beats any two-note combination, even an exact
           one, because fewer inputs means one proof less.
        3. **The two-note combination with the least change** (an exact sum has zero change),
           and among equal change the older pair. Two is the most the chain admits; see
           `chain.max_inputs`.
        4. Otherwise `WalletError`, naming the limit and the balance. To pay more than two notes
           are worth, **consolidate** (docs/COIN-SELECTION.md): send a payment to one of this
           wallet's own addresses and keep the change, then spend the larger note.

        No randomness participates: the same wallet and the same chain always select the same
        notes, so this is testable exactly. The `rng` a caller passes to `build_spend` picks ring
        decoys only; it never changes what is spent.
        """
        self._check_amount_and_fee(amount, fee)
        target = amount + fee
        limit = C.max_inputs(self.parameters)
        candidates = self._spendable_notes()
        if not candidates:
            raise WalletError(
                f"no unspent notes to spend {amount} + {fee} atoms from (balance {self.balance})"
            )

        chosen: tuple[OwnedNote, ...]
        exact = [note for note in candidates if note.value == target]
        if exact:
            chosen = (exact[0],)  # candidates are oldest first
        else:
            covering = [note for note in candidates if note.value > target]
            if covering:
                chosen = (min(covering, key=lambda note: (note.value, note.order)),)
            elif limit >= 2:
                pair = self._cheapest_pair(candidates, target)
                if pair is None:
                    raise self._uncovered(target, amount, fee, limit, len(candidates))
                chosen = tuple(sorted(pair, key=lambda note: note.order))
            else:
                raise self._uncovered(target, amount, fee, limit, len(candidates))
        return CoinSelection(notes=chosen, amount=amount, fee=fee)

    def _uncovered(
        self, target: int, amount: int, fee: int, limit: int, note_count: int
    ) -> WalletError:
        """The refusal for an amount no permitted combination of notes covers.

        It names the limit and how to get past it. "No note covers this" would be misleading
        when the balance is sufficient: the failure is that one transaction may not carry more
        than `limit` proofs, so the funds must be consolidated first.
        """
        return WalletError(
            f"no selection of at most {limit} note(s) covers {amount} + {fee} = {target} atoms: "
            f"balance {self.balance} across {note_count} spendable note(s). A transaction "
            f"carries at most {limit} inputs because each carries a proof against the "
            f"{C.MAX_PROOF_BYTES}-byte per-transaction proof budget; pay a larger amount by "
            "consolidating first -- send a payment to one of this wallet's own addresses and "
            "keep the change (see docs/COIN-SELECTION.md)"
        )

    def spendable_note(self, amount: int, fee: int) -> OwnedNote:
        """A single note that covers `amount + fee`, or `WalletError`.

        The one-input part of `select_notes`: exact match first, then the smallest covering
        note, oldest first among ties. `build_spend` itself uses `select_notes` and may spend
        two notes; this helper remains for callers that specifically want one note.
        """
        self._check_amount_and_fee(amount, fee)
        target = amount + fee
        candidates = self._spendable_notes()
        exact = [note for note in candidates if note.value == target]
        if exact:
            return exact[0]
        covering = [note for note in candidates if note.value > target]
        if covering:
            return min(covering, key=lambda note: (note.value, note.order))
        raise WalletError(f"no unspent note covers {amount} + {fee} (balance {self.balance})")

    def spendable_account(self, amount: int, fee: int) -> Account:
        """The account that owns the note `spendable_note` would use."""
        return self.accounts[self.spendable_note(amount, fee).account]

    def account_for(self, note) -> Account:
        """The account that owns `note`, whether it is an `OwnedNote` or a raw `Output`."""
        for account in self.accounts:
            for owned in account.notes:
                if owned is note or owned.output is note or owned.output == note:
                    return account
        raise WalletError("no account owns that note")

    # ---------------------------------------------------------------- sending
    def _static_accounts_spent(self, notes: tuple[OwnedNote, ...]) -> frozenset[int]:
        """Account indices whose **static** tag this spend burns, so must not receive change.

        A pre-C-8 note's secret is the account's secret, so spending it publishes the account's
        tag: paying change to that account's plain key would create a note nobody can ever spend.
        A one-time-addressed note's secret is fresh, so spending it burns only that note's tag and
        the account itself is unaffected. Multi-input spends can combine both kinds, which is why
        the change rule needs this set rather than assuming only the source account is spent.
        """
        return frozenset(
            note.account
            for note in notes
            if note.secret == self.accounts[note.account].secret
        )

    def _outputs_for(
        self,
        target: Recipient,
        amount: int,
        fee: int,
        total_in: int,
        source_account: int,
        change_account: int | None = None,
        locked_accounts: frozenset[int] = frozenset(),
    ) -> tuple[Output, ...]:
        """The payment and change outputs for a spend whose inputs are worth `total_in`.

        Shared by `build_spend` and `build_replacement`, so a replacement cannot pay change under a
        different rule than an ordinary spend -- the change account cycling, the meta-address
        payment and the C-8 hint are decided once. `total_in` is the sum over **all** inputs, which
        is what makes the balance relation hold for a multi-input spend (PLAN W-1): the change is
        what the inputs are worth over the payment and the fee, not a single note's remainder.
        Raises `WalletError` rather than letting an unaffordable amount reach the prover.

        `locked_accounts` are accounts whose static tag this spend burns (`_static_accounts_spent`).
        A plain-address change output must not pay one of them: its note could never be spent,
        because the tag is already on chain in the same transaction. The change rule cycles past
        them and refuses if there is no free account left.
        """
        if amount <= 0:
            raise WalletError("the amount must be positive")
        change_value = total_in - amount - fee
        if change_value < 0:
            raise WalletError(
                f"the amount {amount} plus the fee {fee} is more than the inputs' value "
                f"{total_in}"
            )
        if change_value >= C.MAX_ATOM:
            # Every output value must be in [0, MAX_ATOM) at the chain (PLAN P0-1); a change
            # output above that could never be accepted, so refuse it here rather than after a
            # proof that the chain will reject.
            raise WalletError(
                f"the change {change_value} is outside the range a note can hold "
                f"(0 <= value < {C.MAX_ATOM}); spend from fewer or smaller inputs"
            )

        outputs: list[Output] = []
        if target.is_stealth:
            payment = ST.make_payment(target.meta, self.parameters)
            outputs.append(Output(key=payment.public, value=amount, hint=payment.hint))
        else:
            outputs.append(Output(key=target.public, value=amount))

        if change_value:
            if target.is_stealth:
                # Fresh one-time key to ourselves: the receiving account keeps its funds
                # spendable, and the change note is unlinkable to this transaction's recipient.
                # A fresh key is safe even when the account's static tag is spent in this
                # transaction: the one-time secret, and so the tag, is a different one.
                index = source_account if change_account is None else change_account
                if not 0 <= index < len(self.accounts):
                    raise WalletError(f"there is no change account {index}")
                change = ST.make_payment(self.accounts[index].meta(), self.parameters)
                outputs.append(Output(key=change.public, value=change_value, hint=change.hint))
            else:
                index = self._plain_change_account(
                    source_account, change_account, locked_accounts
                )
                outputs.append(Output(key=self.accounts[index].public, value=change_value))
        return tuple(outputs)

    def _plain_change_account(
        self,
        source_account: int,
        change_account: int | None,
        locked_accounts: frozenset[int],
    ) -> int:
        """The account a plain-address change output pays: next free account, or a refusal.

        The pre-C-8 rule cycles to the account after the source. With multiple inputs that account
        may be one whose static tag this very spend burns, and paying change to it would burn the
        change; so cycle past every locked account, and refuse rather than build a spend whose
        change is unspendable.
        """
        count = len(self.accounts)
        if change_account is not None:
            if not 0 <= change_account < count:
                raise WalletError(f"there is no change account {change_account}")
            if change_account in locked_accounts:
                raise WalletError(
                    f"change account {change_account}'s key is spent by this transaction's own "
                    "inputs, so a plain-address change output paid to it could never be spent; "
                    "choose another change account or omit --change-account"
                )
            return change_account
        for step in range(1, count + 1):
            index = (source_account + step) % count
            if index not in locked_accounts:
                return index
        raise WalletError(
            "every account's key is spent by this transaction's own inputs, so there is nowhere "
            "to pay plain-address change: pay a meta-address instead, or spend fewer accounts"
        )

    def _notes_for_transaction(self, chain, payload: dict) -> tuple[OwnedNote, ...]:
        """The notes this wallet owns whose spend tags the wire transaction reveals, in tag order.

        A pending spend has not spent anything: its tags are in the node's mempool, not in
        `chain.spent_tags`, so a scan still lists the notes. That is what makes replacement possible
        at all -- the wallet must be able to sign the same notes again.

        Returns them in the transaction's **tag order**, because a replacement must declare the
        same `input_values` in the same order, and each declared value is bound to the note its own
        input proves (PLAN P0-1). The declared values are checked against the notes here: a
        transaction whose declared inputs disagree with the notes this wallet owns was not built by
        this wallet (or the chain state moved under it), and rebuilding it would produce a spend
        that cannot verify.

        Only owned notes are considered, so a transaction this wallet did not build (or cannot
        spend) is refused rather than half-replaced -- including a multi-input transaction some of
        whose tags belong to another wallet.
        """
        tags = tuple(C.payload_tags(payload))
        if not tags:
            raise WalletError(
                "that transaction carries no tags, so this wallet cannot tell which note it "
                "spends and cannot build a replacement for it"
            )
        if len(set(tags)) != len(tags):
            raise WalletError(
                "that transaction spends the same tag twice, which the chain would refuse; this "
                "wallet cannot build a replacement for it"
            )
        declared = tuple(int(value) for value in payload.get("input_values") or ())
        if len(declared) != len(tags):
            raise WalletError(
                f"that transaction carries {len(tags)} tag(s) and {len(declared)} declared input "
                "value(s); one value per input is required, so this wallet cannot rebuild it"
            )
        self.scan(chain)
        owned: dict[bytes, OwnedNote] = {}
        for account in self.accounts:
            for note in account.notes:
                owned.setdefault(note.tag, note)
        try:
            notes = tuple(owned[tag] for tag in tags)
        except KeyError:
            raise WalletError(
                "no note this wallet owns has the tags that transaction spends, so this wallet "
                "cannot replace it. Build the replacement with the wallet that owns every note and "
                "submit it with `replace --tx <file>`"
            ) from None
        values = tuple(note.value for note in notes)
        if values != declared:
            raise WalletError(
                f"that transaction declares input values {declared}, but the notes this wallet "
                f"owns under its tags are worth {values}. The declared values are bound to the "
                "notes by the proof (PLAN P0-1), so this wallet cannot reproduce the transaction; "
                "build the replacement with the wallet that built the original"
            )
        limit = C.max_inputs(self.parameters)
        if len(notes) > limit:
            raise WalletError(
                f"that transaction spends {len(notes)} inputs, over the {limit}-input limit one "
                "transaction can carry; this wallet cannot rebuild it"
            )
        return notes

    def _build_tagged_spend_for(
        self, chain, notes: tuple[OwnedNote, ...], outputs: tuple[Output, ...], fee: int,
        generator,
    ) -> tuple[T.TaggedSpend, tuple[tuple[int, ...], ...]]:
        """Sign one spend over `notes` (one ring, tag and proof per input): the prover seam.

        One place builds the multi-input proof so `build_spend` and `build_replacement` cannot
        disagree about what is signed. Every input is signed over the **same** message (the whole
        transaction: all input values, all outputs, the fee), so the balance relation
        `sum(input_values) == sum(outputs) + fee` covers all inputs at once and each input's
        declared value is, separately, bound to a note by the value-adjusted statement (P0-1).

        `note_values` is passed here and nowhere else: it is the anchor ledger's value classes,
        and without it the builder would sign the raw rings and the chain would refuse the result
        as value-unbound. That omission was a latent W-8 defect for replacements; one shared
        helper is why it cannot reappear in one path only.
        """
        # This generator picks decoy indices; the zero-knowledge masks come from `derive_nonce` (C-6). A predictable mask reveals
        # the secret it was meant to hide, so the default must be cryptographic.
        indices = tuple(chain.ring_for(note.key, generator) for note in notes)
        rings = tuple(
            tuple(chain.pool[position] for position in ring_indices)
            for ring_indices in indices
        )
        spend = T.build_tagged_spend(
            self.parameters,
            secrets=tuple(note.secret for note in notes),
            publics=tuple(note.key for note in notes),
            rings=rings,
            input_values=tuple(note.value for note in notes),
            outputs=outputs,
            fee=fee,
            anchor=chain.anchor,
            rng=generator,
            # The value classes at the anchor (PLAN P0-1): each input's proof is built over its
            # own value-adjusted ring, so every declared value is bound to the note that input
            # opens. Multi-input does not weaken this: the adjustment is per input, from that
            # input's declared value, and every input's ring is checked separately on chain.
            note_values=chain.note_values(),
        )
        return spend, indices

    def build_replacement(
        self,
        chain,
        original: dict,
        recipient: str,
        amount: int,
        fee: int,
        rng: random.Random | None = None,
        change_account: int | None = None,
    ) -> tuple[T.TaggedSpend, tuple[tuple[int, ...], ...]]:
        """Build a higher-fee replacement for a pending transaction this wallet signed (W-8).

        The new spend spends **the same notes** -- the tag is a function of the secret, so signing
        the same notes again reproduces the original's tags exactly -- pays the same `input_values`,
        and moves the difference into the fee. That is the only shape the chain accepts as a
        replacement: same tags, same inputs, strictly higher fee (`Chain.replace`).

        Multi-input replacements are supported since W-1: `_notes_for_transaction` finds every note
        whose tag the original publishes (refusing if this wallet does not own all of them) and
        returns them in tag order, so the rebuilt `input_values` are the original's tuple. One
        ring, tag and proof are produced per input.

        The recipient and amount are the replacement's own: a payment can be corrected (lower
        change, different recipient) and a cancellation passes the sender's own address. The C-8
        output and change rules are the ones `build_spend` uses -- `_outputs_for` and
        `_build_tagged_spend_for` are shared.
        """
        original_fee = int(original.get("fee", 0))
        if fee <= original_fee:
            raise WalletError(
                f"a replacement must pay a strictly higher fee than the {original_fee} atom(s) "
                f"the pending transaction pays; {fee} is not higher. The chain would refuse it"
            )
        if self.signer is not None:
            self._refuse_local_signing("build a replacement")
        self._check_amount_and_fee(amount, fee)
        # Raises if any note is not this wallet's; also refreshes the notes against the chain.
        notes = self._notes_for_transaction(chain, original)
        total_in = sum(note.value for note in notes)
        # Validated before the ring and the prover: a mistyped recipient must not cost a proof.
        target = self.parse_recipient(recipient)
        outputs = self._outputs_for(
            target,
            amount,
            fee,
            total_in,
            notes[0].account,
            change_account,
            locked_accounts=self._static_accounts_spent(notes),
        )

        generator = rng or csprng.fresh()
        return self._build_tagged_spend_for(chain, notes, outputs, fee, generator)

    def cancel_spend(
        self,
        chain,
        original: dict,
        fee: int,
        rng: random.Random | None = None,
    ) -> tuple[T.TaggedSpend, tuple[tuple[int, ...], ...]]:
        """Build the cancellation of a pending spend: spend the same notes back to this wallet.

        A blockchain cannot retract a submitted transaction: only a block spends a tag, and a
        pending transaction has spent nothing yet, so there is no "remove from the mempool"
        operation that other nodes would honour. In this chain -- where a spend is a tagged ring
        signature and the tag belongs to the key, not the note -- the only meaningful cancellation
        is a **replacement whose output pays the sender again**. If it is mined, the value comes
        back (less the higher fee) and the original's tags are consumed by this transaction instead.

        The amount is the whole input value minus the fee, paid to the account of the oldest note
        through its published meta-address, so the returned funds stay spendable by the same
        account. For a multi-input transaction that is the sum of every input, in one output.
        """
        original_fee = int(original.get("fee", 0))
        if fee <= original_fee:
            raise WalletError(
                f"a cancellation must pay a strictly higher fee than the {original_fee} atom(s) "
                f"the pending transaction pays; {fee} is not higher"
            )
        if self.signer is not None:
            self._refuse_local_signing("build a cancellation")
        notes = self._notes_for_transaction(chain, original)
        total_in = sum(note.value for note in notes)
        account = self.accounts[notes[0].account]
        amount = total_in - fee
        if amount <= 0:
            raise WalletError(
                f"the fee {fee} is not smaller than the pending inputs' value {total_in}, so "
                "this cancellation would create no output and burn the whole value"
            )
        return self.build_replacement(
            chain, original, account.receiving_address(), amount, fee, rng=rng
        )

    def build_spend(
        self,
        chain,
        recipient: str,
        amount: int,
        fee: int,
        rng: random.Random | None = None,
        change_account: int | None = None,
    ) -> tuple[T.TaggedSpend, tuple[tuple[int, ...], ...]]:
        """Build a tagged spend, from one note or from the notes `select_notes` chooses.

        The note selection is `select_notes` (PLAN W-1): at most one exact match, else the smallest
        single covering note, else the two-note combination with the least change. The chain admits
        at most `chain.max_inputs(self.parameters)` inputs per transaction -- two at this revision,
        because each input carries a 22,528-byte proof against the 65,536-byte per-transaction
        budget -- so a larger payment must be consolidated first (docs/COIN-SELECTION.md). The
        selection is deterministic; the `rng` only picks ring decoys.

        Each input gets its own ring, secret, tag and proof, all over the one transaction message,
        so the balance relation covers all inputs at once while each declared input value is
        separately bound to its note by the value-adjusted statement (PLAN P0-1).

        If the recipient is a meta-address (C-8), the output pays a **fresh** one-time key and
        carries the hint that lets the recipient's viewing key find it; the change goes to the
        sender's own meta-address for the **oldest input's** account, so the account keeps a
        spendable note instead of being burned by its tag.

        If the recipient is a plain address, the output pays it directly and change cycles to the
        next account from the oldest input's account, exactly as before C-8. That path is retained
        for compatibility -- existing addresses and funds must keep working -- and it is linkable
        by construction.

        The returned second value is this node's local pool positions for the ring: one tuple per
        input, in input order. It is how the wallet reaches the keys to sign over and it never
        crosses the wire. The transaction that results references each member by key hash (PLAN
        S-4), so a peer whose pool holds the same keys in a different order accepts it.

        The slow part is one proof per input: 1-2 minutes each in Python, about a second each on
        the Rust backend.

        With `signer` set (PLAN W-4), the proof is produced by a **separate signing process**:
        this method sends the terms and the chain tip over a loopback channel and returns the
        decoded transaction the service signed. `rng` is then the service's business (mask
        randomness never crosses the channel), `change_account` is refused rather than silently
        ignored, and an unreachable service is an error -- never a local fallback.
        """
        if self.signer is not None:
            if change_account is not None:
                raise WalletError(
                    "a spend delegated to the external signing service (W-4) cannot name a "
                    "change account: the service applies the wallet's default C-8 change rule"
                )
            return self._build_spend_with_signer(chain, recipient, amount, fee)
        self._check_amount_and_fee(amount, fee)
        self.scan(chain)
        selection = self.select_notes(amount, fee)
        # Validated before the ring and the prover: a mistyped recipient must not cost a proof.
        target = self.parse_recipient(recipient)
        outputs = self._outputs_for(
            target,
            amount,
            fee,
            selection.total_in,
            selection.source_account,
            change_account,
            locked_accounts=self._static_accounts_spent(selection.notes),
        )

        generator = rng or csprng.fresh()
        return self._build_tagged_spend_for(
            chain, selection.notes, outputs, fee, generator
        )

    # -------------------------------------------------- delegated signing (W-4)
    def _refuse_local_signing(self, operation: str) -> None:
        """Fail closed when a delegated-signing wallet is asked to sign locally.

        A wallet with `signer` set has **no** local spend path: replacements and cancellations
        are not implemented by the v1 signing service either, so the honest answer is a refusal
        that names the reason. Falling back to the local secret would silently defeat the
        boundary the operator configured.
        """
        raise WalletError(
            f"this wallet's spending is delegated to the external signing service (PLAN W-4), "
            f"which cannot {operation} in this build. Nothing was signed locally: a configured "
            "signer is never bypassed. Build the replacement while the wallet is still local, "
            "or stop the node and use its own wallet"
        )

    def _build_spend_with_signer(self, chain, recipient: str, amount: int, fee: int):
        """Ask the signing service for a proof and decode the transaction it returns.

        The service holds the spend secret; this process holds only the public chain and the
        wire transaction that comes back. Nothing secret travels in either direction: the
        request is `(recipient, amount, fee, tip)`, and the response is exactly the public
        `spend_to_wire` payload any node would accept from a peer.

        The service is trusted to honour the request (it holds the key, so it is trusted with
        everything the key can do); the chain re-verifies the result, but a node cannot tell a
        correctly proven payment to a different address from the one it asked for. That limit is
        stated in `docs/W-4-SIGNING-BOUNDARY.md`, not papered over.
        """
        self._check_amount_and_fee(amount, fee)
        # Validate the address here as well: a mistyped recipient must not cost a remote proof.
        self.parse_recipient(recipient)
        tip = chain.blocks[-1].block_hash().hex() if chain.blocks else None
        try:
            payload = self.signer.sign_spend(recipient, amount, fee, chain_tip=tip)
        except SignerError as error:
            raise WalletError(
                f"the signing service did not sign this spend: {error}. Nothing was signed "
                "locally: a wallet with a signer configured never falls back to its own secret"
            ) from None
        try:
            spend, indices = C.spend_from_wire(
                payload, chain.pool, chain.depth, chain.rows
            )
        except (C.ChainError, TypeError, ValueError, KeyError, IndexError) as error:
            raise WalletError(
                f"the signing service returned a transaction this node cannot decode ({error}); "
                "nothing was submitted"
            ) from None
        if int(spend.fee) != int(fee):
            raise WalletError(
                f"the signing service returned a transaction with fee {spend.fee} for a request "
                f"that asked for {fee}; refusing to submit it"
            )
        return spend, indices


# ========================================================================== watch-only (W-5)
#
# PLAN W-5: "a watch-only wallet follows the chain without holding spend keys."
#
# The feature is one capability, exported one way, and the security property is what the type
# system can enforce rather than what a flag asserts:
#
# * `Wallet.export_watch_key` (per account) and `Wallet.export_watch_only` (a set of accounts)
#   produce `stealth.WatchKey` and `WatchOnlyWallet`. The exported data is the meta-address plus
#   the ML-KEM viewing secret -- nothing else. A `WatchKey` has no field for `secret`, the seed,
#   or the one-time secret `p`, and `slots=True` means none can be attached afterwards.
# * `WatchOnlyWallet` is **not** a `Wallet` subclass and has no conversion to one. Subclassing
#   would inherit `build_spend`, and "every inherited method that spends raises" is a weaker
#   promise than "there is no spend key to spend with". The signing entry points exist on the
#   watch-only type only to *refuse*, with a named error, so a caller that hands one a spend
#   request gets a refusal instead of an AttributeError.
# * The scan does not need the spend key, and that is not a trick: the ownership check needs the
#   public `K`, and a received note's tag is `T_K + A'·XOF(S)`, which is public arithmetic because
#   tag images are additive. A tag is the nullifier the spend publishes, so deriving it grants no
#   signing capability (`stealth.received_tag` proves this equality against the full wallet).
#
# What a watch-only wallet therefore does: detect incoming one-time payments, report exact
# unspent/spent counts and balance, and follow new blocks incrementally. What it cannot do:
# produce a signature, form `p`, or recover the seed -- and no other party can produce one from
# what it holds.
#
# The cost model is the full wallet's, minus the spend key: `docs/W-5-VIEW-KEYS.md` has the
# measurements (per-output filter, per-note ownership check, what the cache saves, linear growth).


class WatchOnlyError(WalletError):
    """A watch-only wallet was asked to do something that requires a spend key."""


@dataclass(frozen=True, slots=True)
class WatchNote:
    """One note a watch-only wallet can see: the output, and the tag that would spend it.

    There is deliberately **no secret field**, and this is the type the watch-only scan returns:
    a caller cannot reach a spend witness through it because the value is not carried. `tag` is
    public data (the nullifier a spend reveals), which is what makes spent status reportable
    without the spend key.

    `slots=True` closes the object: no attribute can be attached to a `WatchNote` after it is
    built, so "a watch note with a secret stuffed into it" is not constructible by accident.
    """

    output: Output
    account: int
    #: `A'·p` encoded: the tag the spend would reveal, derived from `T_K + A'·delta`.
    tag: bytes
    #: Position of this note's output in the chain's output order at the scan that found it.
    order: int = 0

    @property
    def key(self) -> tuple:
        return self.output.key

    @property
    def value(self) -> int:
        return self.output.value

    @property
    def hint(self) -> bytes:
        return self.output.hint


@dataclass(frozen=True, slots=True)
class _Watched:
    """A hint the scan resolved once: which account saw it, and the note's public tag.

    This is the watch-only counterpart of `_Detected`, and the difference is the point: the full
    wallet's cache stores the one-time secret `p` because it will spend; this cache stores only
    the tag, because a watch-only wallet has nothing to spend with.
    """

    account: int
    tag: bytes


@dataclass(slots=True)
class WatchOnlyAccount:
    """One watched account: the exported viewing capability, its notes, and no spend key."""

    index: int
    watch: ST.WatchKey
    parameters: RS.Parameters
    notes: list[WatchNote] = field(default_factory=list)
    #: The derived ML-KEM decapsulation key, cached: a scan uses it once per hinted output.
    _decapsulation: object | None = field(default=None, repr=False, compare=False)
    #: `A'·k` encoded, from the published tag image -- the tag of a pre-C-8 note paid to `K`.
    _plain_tag: bytes | None = field(default=None, repr=False, compare=False)

    def __post_init__(self) -> None:
        if not isinstance(self.watch, ST.WatchKey):
            raise WalletError(
                "a watch-only account needs a stealth.WatchKey, which is exported by "
                "Wallet.export_watch_key; a Wallet or an Account is a spend-capable object and is "
                "refused"
            )
        if type(self.index) is not int or self.index < 0:
            raise WalletError("a watch-only account index must be a non-negative integer")

    def view_key(self):
        """The ML-KEM decapsulation key, derived once and reused (see `decapsulation_key`)."""
        if self._decapsulation is None:
            self._decapsulation = ST.decapsulation_key(self.watch.view_secret)
        return self._decapsulation

    def plain_tag(self) -> bytes:
        """`A'·k` encoded: the tag a pre-C-8 note paid to this account's public key reveals.

        The tag image published in the meta-address *is* `A'·k`, so the watch-only wallet can
        report that note's spent status. It is public data -- the tag is the nullifier a spend
        publishes -- and the encoding is `chain.tag_to_bytes`, the same encoder the spent-tag set
        uses, so the two cannot disagree.
        """
        if self._plain_tag is None:
            self._plain_tag = C.tag_to_bytes(self.watch.tag_image)
        return self._plain_tag

    def receiving_address(self) -> str:
        """The meta-address being watched: what a payer sends to."""
        return self.watch.receiving_address(self.parameters)

    @property
    def public_address(self) -> str:
        """The pre-C-8 address for this account, derived from its published spend public key."""
        return address_of(self.watch.spend_public)

    @property
    def balance(self) -> int:
        return sum(note.value for note in self.notes)


@dataclass(slots=True)
class WatchOnlyWallet:
    """A wallet with a **viewing** capability and no spending one (W-5).

    Created by `Wallet.export_watch_only` (or `from_watch_keys` for keys moved between devices);
    there is no constructor that accepts a seed, a `Wallet`, or an `Account`. It scans the chain
    exactly as the full wallet does -- detection, spent status and balance agree field for field,
    and `tests/test_testnet_watch_only.py` asserts that -- and every spending entry point refuses
    with `WatchOnlyError`.

    The account set is fixed at export: holding the view key is exactly not holding the seed, so
    this wallet cannot derive an account it was not given.
    """

    parameters: RS.Parameters
    accounts: list[WatchOnlyAccount] = field(default_factory=list)
    #: Resolved hints by output id: `_Watched`, or None for a hint that was not ours. The
    #: negative entry is what stops a payer that knows the published viewing public key from
    #: making every scan pay an ownership check. Output ids are content hashes, so a verdict
    #: survives a reorg: the same id means the same output bytes.
    _seen: dict = field(default_factory=dict, repr=False)
    #: Counters from the most recent `scan`. Measured costs, not estimates.
    last_scan_cost: dict = field(default_factory=dict, repr=False)

    def __post_init__(self) -> None:
        if not self.accounts:
            raise WalletError(
                "a watch-only wallet needs at least one account; nothing was exported"
            )
        for account in self.accounts:
            if not isinstance(account, WatchOnlyAccount):
                raise WalletError(
                    "a watch-only wallet holds WatchOnlyAccount objects; a spend-capable "
                    "Account or Wallet is refused"
                )
        if not getattr(self.parameters, "tag_matrix", ()):
            raise WalletError(
                "watch-only scanning needs ring parameters with a tag matrix, or no received "
                "note's spent status could be derived"
            )

    @classmethod
    def from_watch_keys(
        cls, keys, parameters: RS.Parameters
    ) -> "WatchOnlyWallet":
        """Build a watch-only wallet from exported watch keys, preserving their account indices.

        This is the import side of `Wallet.export_watch_key`: the keys may have been moved between
        devices as `WatchKey.encode()` text or kept in memory. Duplicate account indices are
        refused, and a key whose viewing secret does not match its meta-address has already been
        refused by `WatchKey`.
        """
        try:
            selected = tuple(keys)
        except TypeError:
            raise WalletError(f"watch keys must be a sequence, not {keys!r}") from None
        if not selected:
            raise WalletError("a watch-only wallet needs at least one watch key")
        accounts: list[WatchOnlyAccount] = []
        used: set[int] = set()
        for key in selected:
            if not isinstance(key, ST.WatchKey):
                raise WalletError(
                    "a watch-only wallet is built from stealth.WatchKey objects; pass "
                    "Wallet.export_watch_key(index), not a Wallet or an Account"
                )
            if key.index in used:
                raise WalletError(
                    f"two watch keys claim account index {key.index}; a wallet cannot hold two "
                    "different keys under one account number"
                )
            used.add(key.index)
            accounts.append(
                WatchOnlyAccount(index=key.index, watch=key, parameters=parameters)
            )
        networks = {account.watch.network for account in accounts}
        if len(networks) > 1:
            raise WalletError(
                "these watch keys span several networks ("
                + ", ".join(sorted(networks))
                + "); one watch-only wallet watches one network"
            )
        return cls(parameters=parameters, accounts=accounts)

    # ------------------------------------------------------------- addresses
    def _account(self, index: int) -> WatchOnlyAccount:
        """The watched account with this account *index*, or `WalletError`."""
        for account in self.accounts:
            if account.index == index:
                return account
        raise WalletError(
            f"this watch-only wallet has no account {index}; it watches account(s) "
            + ", ".join(str(account.index) for account in self.accounts)
        )

    def receiving_address(self, index: int = 0) -> str:
        """The watched meta-address for account `index` (the address to publish)."""
        return self._account(index).receiving_address()

    def meta_address(self, index: int = 0) -> ST.MetaAddress:
        """The parsed meta-address for account `index`."""
        return self._account(index).watch.meta

    def watch_key(self, index: int = 0) -> ST.WatchKey:
        """The exported capability for account `index` (a copy; it holds the view secret only)."""
        return self._account(index).watch

    @property
    def notes(self) -> tuple[WatchNote, ...]:
        """Every visible unspent note, in scan order."""
        return tuple(note for account in self.accounts for note in account.notes)

    @property
    def balance(self) -> int:
        """The sum of visible **unspent** notes: the real balance, not a lifetime total."""
        return sum(account.balance for account in self.accounts)

    # ---------------------------------------------------------------- notes
    def scan(self, chain) -> int:
        """Refresh visible notes from the chain and return the number of unspent notes.

        The full wallet's scan with the spend key removed: a hinted note is ours when the hint
        opens under one of our viewing keys **and** the note key is `K + A·XOF(S)`; a plain note
        is ours when its key is an account's published spend public key. The note's spend tag is
        then derived from public data, so spent status and balance are exact.

        Per hint the cost is one ML-KEM decapsulation plus one AES-GCM open per account
        (~0.07 ms with the cached key), and per note that is really ours one ownership check
        (~135 ms) plus one tag (~33 ms), cached by output id. `last_scan_cost` records the
        measured counts. A rescan of an unchanged chain pays no decapsulation and no lattice
        arithmetic at all, but still walks the output map.
        """
        return self._scan(chain).unspent_notes

    def rescan(self, chain) -> RescanResult:
        """One scan, reported exactly as a full wallet reports it (including "nothing found")."""
        return self._scan(chain)

    def _scan(self, chain) -> RescanResult:
        spent = chain.spent_tags
        # The account's exported index is its identity; its position is where the note list lives.
        positions = {account.index: position for position, account in enumerate(self.accounts)}
        for account in self.accounts:
            account.notes = []
        cost = {
            "outputs": 0,
            "plain": 0,
            "hinted": 0,
            "decapsulations": 0,
            "claim_checks": 0,
            "cached": 0,
        }
        outputs = 0
        unspent = 0
        spent_notes = 0
        per_account = [0] * len(self.accounts)
        for order, (identifier, note) in enumerate(chain.outputs.items()):
            outputs += 1
            cost["outputs"] += 1
            if note.hint:
                cost["hinted"] += 1
                watched = self._watch_hint_note(identifier, note, spent, cost, order)
                if watched is not None:
                    position = positions[watched.account]
                    self.accounts[position].notes.append(watched)
                    per_account[position] += 1
                    unspent += 1
                elif self._seen.get(identifier) is not None:
                    # The hint opened for this wallet but its tag is already spent: owned
                    # history, not a live note. A restore-style report counts it.
                    spent_notes += 1
                continue
            for position, account in enumerate(self.accounts):
                if note.key != account.watch.spend_public:
                    continue
                tag = account.plain_tag()
                if tag not in spent:
                    account.notes.append(
                        WatchNote(
                            output=note,
                            account=account.index,
                            tag=tag,
                            order=order,
                        )
                    )
                    per_account[position] += 1
                    unspent += 1
                    cost["plain"] += 1
                else:
                    spent_notes += 1
                break
        self.last_scan_cost = cost
        return RescanResult(
            outputs=outputs,
            unspent_notes=unspent,
            spent_notes=spent_notes,
            balance=sum(account.balance for account in self.accounts),
            per_account=tuple(per_account),
        )

    def _watch_hint_note(
        self, identifier: bytes, note: Output, spent, cost: dict, order: int = 0
    ) -> WatchNote | None:
        """Resolve one hinted note to a visible note, or `None`. Uses and fills the cache."""
        if identifier in self._seen:
            cost["cached"] += 1
            seen = self._seen[identifier]
            if seen is None or seen.tag in spent:
                return None
            return WatchNote(
                output=note, account=seen.account, tag=seen.tag, order=order
            )
        for account in self.accounts:
            shared = ST.open_hint_with_key(account.view_key(), note.hint)
            cost["decapsulations"] += 1
            if shared is None:
                continue
            cost["claim_checks"] += 1
            if not ST.claim(
                account.watch.spend_public, note.key, shared, self.parameters
            ):
                # The hint authenticated but does not open this note: a hostile claim. Cache the
                # rejection so the matrix-vector product is not paid again on the next scan.
                self._seen[identifier] = None
                return None
            tag = C.tag_to_bytes(
                ST.received_tag(account.watch.tag_image, shared, self.parameters)
            )
            self._seen[identifier] = _Watched(account=account.index, tag=tag)
            if tag in spent:
                return None
            return WatchNote(
                output=note, account=account.index, tag=tag, order=order
            )
        # The hint was not sealed to any of this wallet's viewing keys.
        self._seen[identifier] = None
        return None

    # ------------------------------------------------------------- refusals
    def _cannot_spend(self, operation: str) -> WatchOnlyError:
        return WatchOnlyError(
            f"this is a watch-only wallet, so it cannot {operation}: it holds the viewing "
            "capability (a meta-address and a view key) and no spend key, so no signing path "
            "exists in it. That separation is the feature, not a missing facility. Spend from "
            "the wallet that exported it -- that one holds the seed"
        )

    def build_spend(
        self,
        chain,
        recipient: str,
        amount: int,
        fee: int,
        rng=None,
        change_account: int | None = None,
    ):
        """Refuse: signing needs the spend key, which a watch-only wallet does not hold.

        The method exists so a caller that treats any wallet uniformly gets a named refusal
        (`WatchOnlyError`) instead of an `AttributeError`. It cannot be satisfied by any argument:
        the one-time secret `p` for a detected note is not derivable from this object's state.
        """
        raise self._cannot_spend("build a spend")

    def build_replacement(
        self,
        chain,
        original: dict,
        recipient: str,
        amount: int,
        fee: int,
        rng=None,
        change_account: int | None = None,
    ):
        """Refuse: a replacement is a new signature, so it needs the spend key."""
        raise self._cannot_spend("build a replacement")

    def cancel_spend(self, chain, original: dict, fee: int, rng=None):
        """Refuse: a cancellation is a replacement, and needs the spend key."""
        raise self._cannot_spend("cancel a spend")


# ============================================================================= recovery (W-6)
#
# PLAN W-6: restoring a phrase has to be a *checked* operation, not a write.
#
# The failure this section exists to prevent is documented in docs/RUNBOOKS.md section 7.3: a
# wrong (but valid) phrase restored with --force onto an existing chain was accepted silently,
# the fingerprint changed, the balance became zero, and the operator believed the restore had
# worked. `wallet.fresh` cannot catch it and, for the repo-derived default wallet, neither can the
# fingerprint -- it is identical on every fresh node. So a restore must, before anything is
# written:
#
#   1. resolve the derivation version and refuse a version this build cannot reproduce (or one
#      that disagrees with the wallet already on disk), naming BOTH versions -- the same phrase
#      under a different version derives different keys and therefore an empty wallet;
#   2. compare the restored fingerprint with the existing wallet's, and demand an explicit
#      confirmation flag when they differ, saying what that means (the existing wallet's notes
#      become unspendable);
#   3. rescan the chain for notes belonging to the restored keys and report notes found and
#      balance -- "0 notes" must be a reported result, not silence that looks like success;
#   4. derive accounts past the wallet's fixed four until the gap limit is reached, and report
#      whether the gap limit (not a chain of account indices) is what stopped the scan.
#
# `preflight_restore` computes all four and returns a `RestorePreflight`. The CLI is a thin shell
# on top: parse arguments, call this, refuse when `assert_restore_confirmed` raises, then write
# only when it did not. Keeping the decision here is what makes it testable at all.


def wallet_for_derivation(phrase: str, parameters: RS.Parameters, version: str) -> Wallet:
    """A wallet for an explicit derivation version, without the build-current lifecycle paths.

    A restore must construct the wallet for the version it is about to install, which is not
    necessarily the build's current `DERIVATION_VERSION` (after a version bump both are known).
    `Wallet.from_mnemonic` is the keystore-owned lifecycle entry point (PLAN W-3) and derives
    under the version the wallet file records; this helper is the explicit-version counterpart
    the restore decision needs, and it refuses an unknown version instead of guessing.
    """
    version = M.check_derivation_version(version)
    words, _recorded = M.split_wallet_file(phrase)
    M.to_entropy(words)
    return Wallet(
        seed=M.wallet_seed(words, version),
        parameters=parameters,
        phrase=words,
        version=version,
    )


def chain_expects_notes(chain) -> bool:
    """True when the chain carries notes a phrase-derived wallet could have owned.

    A fresh chain holds only its genesis allocation, which is burned (derived by hash-to-key, so
    no phrase can own it); "0 notes found" there is the expected result, not a wrong phrase.
    Anything else -- a later block, or an output the genesis did not account for -- makes a restore
    that finds nothing suspicious, and the caller must say so rather than report success.
    """
    if chain is None:
        return False
    if chain.height > 0:
        return True
    # Genesis always creates at least one output; a chain with extra outputs created notes.
    accounted_for_by_genesis = len(chain.genesis_allocations or ()) or 1
    return len(chain.outputs) > accounted_for_by_genesis


@dataclass(frozen=True)
class RestorePreflight:
    """Everything a restore must decide before it writes a single byte.

    Returned by `preflight_restore`. The CLI is expected to print `report_lines()`, call
    `assert_restore_confirmed(replace_wallet=args.replace_wallet)`, and only then write
    `mnemonic.format_wallet_file(preflight.phrase, preflight.version)` (or seal it into the
    keystore). A caller that writes without those two calls has bypassed the W-6 guard.
    """

    #: The bare BIP-39 words being installed (never printed/logged).
    phrase: str = field(repr=False)
    #: The version the wallet will be derived with.
    version: str
    #: Short non-secret wallet id of the phrase+version being installed.
    fingerprint: str

    #: True when a wallet file/keystore already exists in the data directory.
    existing_present: bool
    #: False when an existing wallet is present but could not be read/unlocked (no fingerprint).
    existing_readable: bool
    #: The existing wallet's recorded version, when its file records one.
    existing_version: str | None
    #: The existing wallet's fingerprint, when its phrase could be read.
    existing_fingerprint: str | None
    #: True when the existing wallet's version was assumed (its file records none).
    existing_version_assumed: bool

    #: Whether a chain file was loaded for the rescan.
    chain_present: bool
    chain_height: int
    chain_outputs: int
    #: Whether the chain has anything a restored wallet could own (see `chain_expects_notes`).
    chain_expects_notes: bool
    #: Account discovery result, or None when there was no chain to scan.
    discovery: DiscoveryResult | None
    #: The scan of the chain: notes found (spent or not), unspent notes, balance.
    rescan: RescanResult

    @property
    def fingerprint_matches(self) -> bool | None:
        """None when there was nothing readable to compare with."""
        if self.existing_fingerprint is None:
            return None
        return self.existing_fingerprint == self.fingerprint

    @property
    def replaces_a_different_wallet(self) -> bool:
        """True only when we *know* the existing wallet is a different wallet."""
        return self.fingerprint_matches is False

    @property
    def scan_found_nothing_but_chain_has_notes(self) -> bool:
        return self.chain_present and self.chain_expects_notes and not self.rescan.found_anything

    def confirmation_reasons(self) -> tuple[str, ...]:
        """Why `--replace-wallet` is required, in the operator's terms."""
        reasons: list[str] = []
        if self.replaces_a_different_wallet:
            reasons.append(
                f"the existing wallet has fingerprint {self.existing_fingerprint}, but this "
                f"phrase derives fingerprint {self.fingerprint}. Replacing it overwrites the only "
                "on-disk copy of the existing wallet phrase; any note the existing wallet owns on "
                "this chain (or any other) becomes unspendable unless that phrase is written down "
                "somewhere else"
            )
        if self.existing_present and not self.existing_readable:
            reasons.append(
                "the existing wallet could not be read, so its fingerprint cannot be compared. "
                "This tool cannot verify that you are restoring the same wallet; if the existing "
                "wallet holds notes, replacing it makes them unspendable"
            )
        if self.scan_found_nothing_but_chain_has_notes:
            reasons.append(
                f"the restored wallet found 0 notes on a chain with {self.chain_outputs} "
                f"output(s) (height {self.chain_height}). This phrase is not confirmed to be the "
                "chain's wallet; installing it replaces the wallet file and the previous wallet's "
                "notes become unspendable with the new phrase"
            )
        return tuple(reasons)

    @property
    def requires_confirmation(self) -> bool:
        return bool(self.confirmation_reasons())

    def assert_restore_confirmed(self, *, replace_wallet: bool) -> None:
        """Refuse an unconfirmed replacement, naming every reason -- or return quietly.

        The last line is the exact flag the operator must type. This is the guard the
        wrong-phrase-with---force case used to lack: --force alone is not confirmation that a
        *different* wallet may replace a funded one.
        """
        reasons = self.confirmation_reasons()
        if reasons and not replace_wallet:
            raise WalletError(
                "refusing to replace this wallet without explicit confirmation:\n  - "
                + "\n  - ".join(reasons)
                + "\nThis is a different wallet from the one on disk, or it could not be "
                "confirmed. Pass --replace-wallet to confirm the replacement, or stop and check "
                "the phrase."
            )

    def report_lines(self) -> tuple[str, ...]:
        """The operator-facing scan report. Says "found nothing" as a result, not by omission."""
        lines = [f"derivation   {self.version}"]
        if self.discovery is not None:
            lines.append(f"accounts     {self.discovery.describe()}")
            lines.append(
                f"rescan       chain height {self.chain_height}, "
                f"{self.chain_outputs} output(s): {self.rescan.describe()}"
            )
        else:
            lines.append(
                "rescan       no chain file in this data directory: nothing was scanned "
                "(the phrase is installed, not verified)"
            )
        return tuple(lines)


def preflight_restore(
    phrase: str,
    parameters: RS.Parameters,
    *,
    version: str | None = None,
    existing_phrase: str | None = None,
    existing_present: bool | None = None,
    chain=None,
    gap_limit: int = GAP_LIMIT,
    accounts: int = ACCOUNTS,
) -> RestorePreflight:
    """Decide whether a restore may proceed, and what it will find. Writes nothing.

    Arguments, all mandatory decisions for the caller:

    * `phrase` -- the recovery phrase text to install: bare BIP-39 words or a wallet-file payload
      with its ``# radix-wallet-derivation=`` line. Raises `MnemonicError` if it is not a valid
      phrase.
    * `version` -- the derivation version to install, or None to use the phrase payload's recorded
      version (or this build's current version for a bare phrase). A version this build cannot
      reproduce is refused with `DerivationVersionError` naming both versions; a version that
      disagrees with the existing wallet's is refused the same way.
    * `existing_phrase` -- the phrase text of the wallet file/keystore currently on disk, when the
      caller could read and unlock it. Its fingerprint is compared with the restored one. When
      `existing_present` is True and this is None (locked keystore, unreadable file), the caller
      cannot compare fingerprints and the preflight says so and demands confirmation.
    * `chain` -- the loaded local chain to rescan, or None when the data directory has no chain.
      Rescanning is local-file-only: there is no peer reindex in this revision (PLAN W-6/O-5).

    Raises `DerivationVersionError` for a version problem (naming both versions),
    `MnemonicError` for a bad phrase, and `WalletError` for an invalid gap limit/account count.
    """
    requested = None if version is None else M.check_derivation_version(version)
    input_words, input_recorded = M.split_wallet_file(phrase)
    if input_recorded is not None:
        input_recorded = M.check_derivation_version(input_recorded)
        if requested is not None and requested != input_recorded:
            raise M.DerivationVersionError(
                f"the phrase text records derivation version {input_recorded!r}, but "
                f"{requested!r} was requested. The same words under a different version derive "
                "different keys, so this would open a different, empty wallet. Refusing; use "
                f"derivation version {input_recorded!r}."
            )
        requested = input_recorded
    resolved_version = M.check_derivation_version(requested or M.DERIVATION_VERSION)
    # Raises on a bad checksum before any key derivation happens.
    M.to_entropy(input_words)

    # ---- the wallet already on disk, version first: a version disagreement is a hard refusal
    # that costs no key derivation to detect, and it is the failure mode that would silently
    # produce an empty wallet rather than an error.
    present = existing_present if existing_present is not None else existing_phrase is not None
    existing_words: str | None = None
    existing_version: str | None = None
    version_assumed = False
    if existing_phrase is not None:
        try:
            existing_words, existing_recorded = M.split_wallet_file(existing_phrase)
        except M.MnemonicError:
            existing_words = None
        else:
            existing_version = existing_recorded or M.DERIVATION_VERSION
            version_assumed = existing_recorded is None
            # An existing wallet written by a version this build cannot reproduce cannot be
            # compared safely: restoring anything over it may orphan notes we cannot derive.
            existing_version = M.check_derivation_version(existing_version)
            if existing_version != resolved_version:
                raise M.DerivationVersionError(
                    f"the wallet on disk records derivation version {existing_version!r}, but "
                    f"this restore would derive {resolved_version!r}. The same phrase under a "
                    "different derivation version derives different keys, so the notes on this "
                    "chain belong to the version on disk and would become unspendable. Refusing; "
                    f"restore with derivation version {existing_version!r}."
                )

    wallet = wallet_for_derivation(input_words, parameters, resolved_version)
    fingerprint = wallet.fingerprint

    readable = False
    existing_fingerprint: str | None = None
    if existing_words is not None:
        try:
            M.to_entropy(existing_words)
        except M.MnemonicError:
            readable = False
        else:
            readable = True
            existing_fingerprint = fingerprint_of(
                M.wallet_seed(existing_words, existing_version)
            )

    # ---- the chain
    discovery: DiscoveryResult | None = None
    rescan = RescanResult(outputs=0, unspent_notes=0, spent_notes=0, balance=0, per_account=())
    chain_height = 0
    chain_outputs = 0
    expects_notes = False
    if chain is not None:
        chain_height = chain.height
        chain_outputs = len(chain.outputs)
        expects_notes = chain_expects_notes(chain)
        discovery = wallet.discover(chain, gap_limit=gap_limit, minimum_accounts=accounts)
        rescan = wallet.rescan(chain)
        if not rescan.found_anything and expects_notes:
            # "The same notes, or a refusal naming both versions": if another known version
            # finds this phrase's notes on the chain, say so instead of reporting an empty
            # wallet. Only known versions are probed, so this costs nothing in the normal case.
            for candidate in M.KNOWN_DERIVATION_VERSIONS:
                if candidate == resolved_version:
                    continue
                alternate = wallet_for_derivation(input_words, parameters, candidate)
                alternate.discover(chain, gap_limit=gap_limit, minimum_accounts=accounts)
                alternate_found = alternate.rescan(chain)
                if alternate_found.found_anything:
                    raise M.DerivationVersionError(
                        f"this phrase finds 0 notes under derivation version "
                        f"{resolved_version!r}, but finds {alternate_found.notes_found} note(s) "
                        f"under {candidate!r}. Refusing to restore under "
                        f"{resolved_version!r}: the notes on this chain belong to "
                        f"{candidate!r}. Restore with derivation version {candidate!r}."
                    )

    return RestorePreflight(
        phrase=input_words,
        version=resolved_version,
        fingerprint=fingerprint,
        existing_present=present,
        existing_readable=readable,
        existing_version=existing_version,
        existing_fingerprint=existing_fingerprint,
        existing_version_assumed=version_assumed,
        chain_present=chain is not None,
        chain_height=chain_height,
        chain_outputs=chain_outputs,
        chain_expects_notes=expects_notes,
        discovery=discovery,
        rescan=rescan,
    )


# ============================================================================ keystore (W-3)
#
# PLAN W-3: the recovery phrase used to sit in `wallet.mnemonic` as plain text, protected only
# by file mode bits (a no-op on Windows). It now lives in `wallet.keystore`, encrypted with
# scrypt + AES-256-GCM by `radix_core.wallet_keystore`, under a passphrase the operator supplies.
#
# The plaintext file is still READ, but only to migrate it: `migrate_plaintext_wallet` writes
# the keystore, re-opens it from disk to prove it is readable, and only then removes the
# plaintext copy. A migration that leaves the plaintext behind would be worse than none, because
# the operator would believe the wallet is protected.

#: The encrypted wallet file this build writes.
KEYSTORE_FILE = "wallet.keystore"

#: The pre-W-3 plaintext phrase file. Read only to migrate; removed after a verified conversion.
LEGACY_PHRASE_FILE = "wallet.mnemonic"

#: Persistent AES-GCM nonce history for keystore writes. It is not needed to decrypt a wallet
#: (only the salt stored in the envelope is), but it must not be restored from an older backup
#: while the wallet file is newer; see `radix_core.providers.AeadNonceRegistry`.
KEYSTORE_NONCE_FILE = "wallet-nonces.sqlite3"

#: Alias kept explicit at this layer: the keystore bounds passwords in bytes, and the node/CLI
#: turn operator text into UTF-8 before they get here.
MAX_WALLET_PASSPHRASE_BYTES = MAX_WALLET_PASSWORD_BYTES

#: Refuse an implausibly large plaintext migration source instead of reading an arbitrary file.
MAX_LEGACY_PHRASE_FILE_BYTES = 4_096


class KeystoreError(WalletError):
    """The encrypted wallet file could not be written, unlocked, verified, or migrated."""


def keystore_nonce_registry(data_dir: str | os.PathLike) -> AeadNonceRegistry:
    """The persistent nonce registry that must exist beside a keystore being written."""
    directory = ensure_private_directory(Path(data_dir))
    return AeadNonceRegistry(
        max_entries=None, database_path=directory / KEYSTORE_NONCE_FILE
    )


def clean_wallet_text(text: str) -> str:
    """Return canonical wallet-file text, or raise `KeystoreError`.

    The payload is the whole wallet file, not just the words: a bare BIP-39 phrase (what a human
    writes on paper, and what the pre-W-3 `wallet.mnemonic` held) or the same phrase plus its
    ``# radix-wallet-derivation=`` line. Keeping the version line inside the encrypted keystore is
    what lets a future derivation bump open an old keystore with the version that wrote it instead
    of silently deriving a different, empty wallet (PLAN W-6).

    The BIP-39 checksum is re-run on everything decrypted, so a corrupt keystore cannot yield a
    phrase that `Wallet.from_mnemonic` would accept as some other wallet.
    """
    if type(text) is not str:
        raise KeystoreError("a wallet file must be text")
    try:
        phrase, version = M.split_wallet_file(text)
    except M.MnemonicError as error:
        raise KeystoreError(f"the wallet file is invalid: {error}") from None
    try:
        M.to_entropy(phrase)
    except M.MnemonicError as error:
        raise KeystoreError(f"a wallet phrase is invalid: {error}") from None
    try:
        return M.format_wallet_file(phrase, version or M.DERIVATION_VERSION)
    except M.MnemonicError as error:
        raise KeystoreError(f"the wallet derivation version is unusable: {error}") from None


def _wallet_text_payload(text: str) -> bytes:
    """The exact bytes sealed into the keystore: canonical wallet-file text as UTF-8."""
    return clean_wallet_text(text).encode("utf-8")


def _open_wallet_text_payload(payload: bytes) -> str:
    try:
        text = payload.decode("utf-8")
    except UnicodeDecodeError:
        raise KeystoreError(
            "the decrypted wallet file is not valid UTF-8; the keystore is corrupt"
        ) from None
    return clean_wallet_text(text)


def seal_wallet_text(
    text: str, password: bytes, *, nonce_registry: AeadNonceRegistry
) -> bytes:
    """Encrypt wallet-file text into a keystore envelope (bytes, not yet written to a file)."""
    try:
        return seal_secret_v1(
            _wallet_text_payload(text), password, nonce_registry=nonce_registry
        )
    except WalletStoreError as error:
        raise KeystoreError(f"the wallet file could not be encrypted: {error}") from None


def open_wallet_text(envelope: bytes, password: bytes) -> str:
    """Authenticate/decrypt a keystore envelope and return canonical wallet-file text."""
    try:
        payload = open_secret_v1(envelope, password)
    except WalletStoreError as error:
        raise KeystoreError(str(error)) from None
    return _open_wallet_text_payload(payload)


def save_wallet_keystore(
    path: str | os.PathLike,
    text: str,
    password: bytes,
    *,
    nonce_registry: AeadNonceRegistry,
) -> None:
    """Create a new keystore file exclusively; never overwrite an existing file."""
    try:
        save_secret_file_v1(
            path, _wallet_text_payload(text), password, nonce_registry=nonce_registry
        )
    except WalletStoreError as error:
        raise KeystoreError(f"the wallet keystore could not be written: {error}") from None


def load_wallet_keystore(path: str | os.PathLike, password: bytes) -> str:
    """Read and unlock a keystore file; raises `KeystoreError` on damage or wrong password."""
    try:
        payload = load_secret_file_v1(path, password)
    except WalletStoreError as error:
        raise KeystoreError(str(error)) from None
    return _open_wallet_text_payload(payload)


def read_plaintext_wallet(data_dir: str | os.PathLike) -> str:
    """Read the legacy plaintext wallet file, validating size, encoding and phrase/version."""
    path = Path(data_dir) / LEGACY_PHRASE_FILE
    try:
        raw = path.read_bytes()
    except OSError as error:
        raise KeystoreError(f"the plaintext wallet at {path} could not be read ({error})") from None
    if len(raw) > MAX_LEGACY_PHRASE_FILE_BYTES:
        raise KeystoreError(
            f"the plaintext wallet at {path} is larger than "
            f"{MAX_LEGACY_PHRASE_FILE_BYTES} bytes and is not a wallet file"
        )
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        raise KeystoreError(f"the plaintext wallet at {path} is not valid UTF-8") from None
    return clean_wallet_text(text)


def _sync_directory(path: Path) -> None:
    """Best-effort POSIX directory fsync; Windows cannot open a directory for fsync."""
    if os.name == "nt":
        return
    try:
        descriptor = os.open(path, os.O_RDONLY)
    except OSError:  # pragma: no cover - location-dependent
        return
    try:
        os.fsync(descriptor)
    except OSError:  # pragma: no cover - some filesystems reject directory fsync
        return
    finally:
        os.close(descriptor)


def _publish_keystore(temporary: Path, final: Path, *, replace: bool) -> None:
    """Move a verified temporary keystore into place without ever clobbering by accident."""
    if replace:
        os.replace(temporary, final)
        _sync_directory(final.parent)
        return
    try:
        # link(2) is atomic and fails with FileExistsError instead of overwriting, so two
        # processes cannot both believe they created the wallet. The temporary name is then
        # unlinked; the published file keeps its own inode.
        os.link(temporary, final)
    except FileExistsError:
        raise KeystoreError(
            f"{final} already exists; refusing to overwrite an existing wallet keystore"
        ) from None
    except OSError:
        # A filesystem without hard links (some network/FAT mounts). Rename is the best
        # available, so refuse to replace and only then move the verified file into place.
        if final.exists():
            raise KeystoreError(
                f"{final} already exists; refusing to overwrite an existing wallet keystore"
            ) from None
        os.replace(temporary, final)
    else:
        try:
            temporary.unlink()
        except OSError:  # pragma: no cover - cleanup only
            pass
    _sync_directory(final.parent)


def write_wallet_keystore(
    data_dir: str | os.PathLike,
    text: str,
    password: bytes,
    *,
    replace: bool = False,
) -> Path:
    """Write, verify and atomically publish a keystore; return its path.

    The file is written under a temporary name, re-opened with the same passphrase and compared
    against the wallet text *before* it is published, so a truncated/damaged write can never
    become the wallet a later start reads. With ``replace=False`` an existing keystore is refused,
    which is what makes a second node on one data directory fail instead of racing.
    """
    directory = ensure_private_directory(Path(data_dir))
    final = directory / KEYSTORE_FILE
    cleaned = clean_wallet_text(text)
    if final.exists() and not replace:
        raise KeystoreError(
            f"{final} already exists; refusing to overwrite an existing wallet keystore"
        )
    registry = keystore_nonce_registry(directory)
    temporary = directory / f".wallet-keystore-tmp-{secrets.token_hex(8)}"
    try:
        save_wallet_keystore(temporary, cleaned, password, nonce_registry=registry)
        # Verify the bytes that were just written, not the object that produced them.
        if load_wallet_keystore(temporary, password) != cleaned:
            raise KeystoreError(
                "the new wallet keystore did not read back as the same wallet file; "
                "nothing was published"
            )
        _publish_keystore(temporary, final, replace=replace)
    finally:
        try:
            temporary.unlink()
        except OSError:
            pass
    return final


def read_wallet_keystore(data_dir: str | os.PathLike, password: bytes) -> str:
    """Unlock the keystore in ``data_dir`` or raise `KeystoreError`."""
    path = Path(data_dir) / KEYSTORE_FILE
    if not path.exists():
        raise KeystoreError(f"no encrypted wallet keystore at {path}")
    return load_wallet_keystore(path, password)


# ------------------------------------------------------------------- OS keystore (W-4)
#
# PLAN W-4. The wallet file is still the W-3 envelope; the **passphrase** that opens it can be
# kept in the operating system's per-user keystore instead of an environment variable or a 0600
# file. This layer owns the data-directory file name and the operator-facing errors; the
# platform call itself is in `radix_core.wallet_keystore`, so the same restriction applies here
# as there: it protects the passphrase against a stolen **file**, not against code running as
# the logged-in user. The `signer` command is the process W-4 actually moves signing into; the
# OS keystore is how that process unlocks the wallet without an environment variable.

#: The passphrase copy the OS keystore protects, beside `wallet.keystore`. Not a wallet file:
#: deleting it loses no funds, only the convenience of not typing the passphrase.
OS_KEYSTORE_FILE = "wallet-passphrase.dpapi"


def save_wallet_passphrase_in_os_keystore(
    data_dir: str | os.PathLike, password: bytes
) -> Path:
    """Protect `password` with the OS keystore and store it beside the keystore.

    The caller is expected to have verified the passphrase opens the wallet first (the CLI
    does): storing a typo would only fail later, behind a DPAPI error that looks like a missing
    key rather than a wrong passphrase.
    """
    directory = ensure_private_directory(Path(data_dir))
    path = directory / OS_KEYSTORE_FILE
    try:
        save_passphrase_os_keystore(path, password)
    except OsKeystoreError as error:
        raise KeystoreError(
            f"the wallet passphrase could not be stored in the OS keystore: {error}"
        ) from None
    return path


def load_wallet_passphrase_from_os_keystore(data_dir: str | os.PathLike) -> bytes:
    """Return the passphrase the OS keystore protects, or raise `KeystoreError`."""
    path = Path(data_dir) / OS_KEYSTORE_FILE
    if not path.exists():
        raise KeystoreError(
            f"no OS-keystore passphrase at {path}. Store one with: wallet --keychain-store"
        )
    try:
        return load_passphrase_os_keystore(path)
    except OsKeystoreError as error:
        raise KeystoreError(
            f"the OS-keystore passphrase at {path} could not be read ({error}). The wallet "
            "keystore was not touched and no other passphrase source is tried: a value that "
            "fails to unprotect is not evidence that the wallet is a different wallet"
        ) from None


def remove_wallet_passphrase_from_os_keystore(data_dir: str | os.PathLike) -> bool:
    """Delete the OS-keystore passphrase copy, if any. Returns False when there was none."""
    path = Path(data_dir) / OS_KEYSTORE_FILE
    try:
        return remove_passphrase_os_keystore(path)
    except OsKeystoreError as error:
        raise KeystoreError(
            f"the OS-keystore passphrase at {path} could not be removed ({error})"
        ) from None


def os_keystore_status(data_dir: str | os.PathLike) -> dict:
    """What this build can do with an OS keystore here, and whether one is stored.

    Reported by `wallet --keychain-status`: an operator should be able to see whether the
    passphrase is in the OS store **and whether this OS user can still open it** before relying
    on it. A copy made under another Windows user is `stored` but not `readable`; catching that
    here is the difference between a diagnostic and a surprise at the next node start.
    """
    path = Path(data_dir) / OS_KEYSTORE_FILE
    status = {
        "available": os_keystore_available(),
        "backend": os_keystore_description(),
        "file": str(path),
        "stored": path.exists(),
        "readable": False,
        "error": None,
    }
    if status["stored"]:
        try:
            load_wallet_passphrase_from_os_keystore(data_dir)
        except KeystoreError as error:
            status["error"] = str(error)
        else:
            status["readable"] = True
    return status



def remove_plaintext_wallet(data_dir: str | os.PathLike) -> None:
    """Remove the legacy plaintext phrase file, loudly failing rather than leaving it behind.

    Callers must verify the keystore first. This is deliberately a separate step from writing
    the keystore so the ordering between "new copy readable" and "old copy gone" is explicit in
    every caller instead of hidden in a helper.
    """
    directory = Path(data_dir)
    path = directory / LEGACY_PHRASE_FILE
    try:
        path.unlink()
    except FileNotFoundError:
        return
    except OSError as error:
        raise KeystoreError(
            f"the plaintext wallet at {path} could not be removed ({error}). Remove it "
            "yourself: leaving a plaintext copy defeats the encryption."
        ) from None
    _sync_directory(directory)


def migrate_plaintext_wallet(data_dir: str | os.PathLike, password: bytes) -> str:
    """Convert ``wallet.mnemonic`` to ``wallet.keystore`` without losing the wallet.

    Order is the guarantee: read + validate the plaintext phrase, write a verified keystore,
    re-open the published keystore and compare the phrase, and only then delete the plaintext
    file. A failure at any earlier step leaves the plaintext file untouched, so the wallet is
    never in a state where the only copy is unverified.

    If both files already exist they must hold the same phrase (an interrupted earlier
    migration); then the verified keystore is kept and the plaintext is removed. A keystore that
    cannot be opened, or that holds a different phrase, is a refusal: choosing one of two
    wallets automatically could destroy funds.
    """
    directory = Path(data_dir)
    legacy = directory / LEGACY_PHRASE_FILE
    keystore = directory / KEYSTORE_FILE
    if not legacy.exists():
        raise KeystoreError(f"no plaintext wallet to migrate at {legacy}")

    phrase = read_plaintext_wallet(directory)
    if keystore.exists():
        existing = read_wallet_keystore(directory, password)
        if existing != phrase:
            raise KeystoreError(
                f"{keystore} and {legacy} both exist but hold different wallets; refusing "
                "to choose one. Verify the keystore (start the node, or restore from the "
                "phrase you trust), then move the other file aside yourself."
            )
    else:
        write_wallet_keystore(directory, phrase, password)
        # Verify the published file: this is the copy the next start will read.
        if read_wallet_keystore(directory, password) != phrase:
            raise KeystoreError(
                "the new wallet keystore did not verify after publication; the plaintext "
                "wallet was left in place"
            )

    # Only now, with a readable keystore holding the same phrase, is the plaintext safe to
    # remove. `remove_plaintext_wallet` fails loudly rather than leave a plaintext copy behind.
    remove_plaintext_wallet(directory)
    return phrase


# ==================================================== signing outside this process (W-4)
#
# PLAN W-4's literal done-when is "signing happens outside the node process". It is a separate
# item from W-3's encryption because of the cryptography: a SMILE ring signature needs the wallet
# secret **in memory while a proof is generated**, so "keep the key in a vault and ask the vault
# to sign" is not a one-line bridge -- the component that proves must hold the secret. This
# section is that component, as a separate **process**:
#
#   signer process (SignerService below)             node / CLI process
#   -------------------------------------            ---------------------------
#   wallet.keystore + passphrase                     public chain only
#   full Wallet, spend secret in memory              its Wallet has `.signer` set
#   builds the ring proof                            sends (to, amount, fee, chain_tip)
#   returns the public wire transaction              submits that transaction to a node
#
# What crosses the channel is exactly what a peer would send: `(to, amount, fee, chain_tip)` one
# way, and the `spend_to_wire` payload the other. The seed, the spend secret, the one-time note
# secrets and the proof masks never cross it. The service listens on a loopback IP literal only,
# requires a 32-byte per-session token that is written to a 0600 descriptor file, and the
# client fails closed: a wallet with a signer configured never signs locally when the service is
# unreachable.
#
# Two honest limits, in the code rather than only in the document:
#
# * the service is **trusted**, not verified. It holds the key, so it can pay anyone. The
#   node-side check catches a wrong fee, a malformed payload and a stale anchor; the chain
#   re-verifies the proof. But a node cannot tell a correctly proven payment to a different
#   address than the one it asked for -- that needs the signer to enforce its own policy, which
#   v1 does not do. See `docs/W-4-SIGNING-BOUNDARY.md`.
# * the service holds the decrypted seed in its own memory for its lifetime. Process separation
#   moves where that is; it does not make it disappear. Python cannot reliably zeroize, which is
#   the same limitation W-3 records (and C-10's review records for the prover).

#: Where a running service publishes its endpoint and session token, beside the keystore.
SIGNER_DESCRIPTOR_FILE = "signer.json"

#: The protocol version. A version mismatch is a named refusal in both directions.
SIGNER_PROTOCOL_VERSION = 1

#: The service binds this address literally; a non-loopback host is refused before binding.
SIGNER_HOST = "127.0.0.1"

#: The per-session bearer token. It is a capability: the descriptor file that holds it is 0600
#: and a loader refuses a group/other-readable one on POSIX.
SIGNER_TOKEN_BYTES = 32

#: Bounds on the framed JSON. A request carries one meta-address (5,010 characters at the
#: default parameters), so 64 KiB is generous. A reply carries one wire transaction; W-1 measured
#: a two-input payload at 245,807 bytes, so 2 MiB bounds a hostile or broken service's output
#: with room to spare.
SIGNER_MAX_REQUEST_BYTES = 64 * 1024
SIGNER_MAX_RESPONSE_BYTES = 2 * 1024 * 1024
MAX_SIGNER_RECIPIENT_CHARS = 8_192
MAX_SIGNER_ERROR_CHARS = 1_024
MAX_SIGNER_DESCRIPTOR_BYTES = 4_096

#: A connect must not hang; a proof may take minutes on the Python backend.
SIGNER_CONNECT_TIMEOUT = 10.0
SIGNER_DEFAULT_TIMEOUT = 600.0
#: How long the service waits for one request frame before giving up on that connection.
SIGNER_IO_TIMEOUT = 30.0

#: The exact field sets a request may carry. An unknown field is a refusal, not a decoration:
#: two spellings of one request are how a signing policy gets bypassed.
_SIGNER_BASE_FIELDS = frozenset({"v", "op", "token"})
_SIGNER_STATUS_FIELDS = _SIGNER_BASE_FIELDS
_SIGNER_SIGN_FIELDS = _SIGNER_BASE_FIELDS | {"to", "amount", "fee", "chain_tip"}


class SignerError(WalletError):
    """A signing request could not be delivered, authenticated, decoded, or served."""


def _signer_loopback_host(host: str) -> str:
    """Return `host` if it is a loopback IP literal; refuse anything else.

    A signing service holds the wallet's spend secret. Binding it to a routable address would
    hand every peer with the token the wallet, so the endpoint is restricted before any socket
    work: numeric loopback literals only, not hostnames.
    """
    if type(host) is not str or not host:
        raise SignerError("a signing service host must be a non-empty string")
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        raise SignerError(
            f"the signing service address {host!r} is not an IP literal; a signer endpoint must "
            "be a loopback address such as 127.0.0.1"
        ) from None
    if not address.is_loopback:
        raise SignerError(
            f"the signing service address {host!r} is not loopback; a signing service holds the "
            "wallet's spend secret and must never be reachable from the network"
        )
    if address.version != 4:
        raise SignerError(
            f"the signing service address {host!r} is IPv6; this build's signing service binds "
            "an IPv4 loopback address such as 127.0.0.1"
        )
    return host


def _signer_integer(value, name: str) -> int:
    """An exact JSON integer, refusing `True`/`1.0` under the value."""
    if type(value) is not int:
        raise SignerError(f"{name} must be an exact JSON integer, not {type(value).__name__}")
    return value


@dataclass(frozen=True, slots=True)
class SignerDescriptor:
    """Where a signing service listens, and the token that may ask it to sign.

    This is a capability, not a public record: possession of the token means "you may ask this
    process to spend this wallet". It is stored beside the wallet keystore with the same 0600
    discipline the keystore has, and the loader refuses a group/other-readable copy on POSIX.
    """

    host: str
    port: int
    token: bytes
    pid: int
    fingerprint: str
    height: int = 0
    tip: str | None = None

    def __post_init__(self) -> None:
        canonical = _signer_loopback_host(self.host)
        if canonical != self.host:
            raise SignerError(
                f"the signing service host {self.host!r} is not a canonical loopback literal; "
                f"write it as {canonical!r}"
            )
        if _signer_integer(self.port, "a signing service port") < 1 or self.port > 65_535:
            raise SignerError("a signing service port must be in 1..65535")
        if type(self.token) is not bytes or len(self.token) != SIGNER_TOKEN_BYTES:
            raise SignerError(
                f"a signing service token must be exactly {SIGNER_TOKEN_BYTES} bytes"
            )
        if _signer_integer(self.pid, "a signing service pid") < 1:
            raise SignerError("a signing service pid must be a positive integer")
        if (
            type(self.fingerprint) is not str
            or len(self.fingerprint) != 8
            or any(character not in "0123456789abcdef" for character in self.fingerprint)
        ):
            raise SignerError("a signing service fingerprint must be 8 lowercase hex characters")
        if _signer_integer(self.height, "a signing service chain height") < 0:
            raise SignerError("a signing service chain height cannot be negative")
        if self.tip is not None and (
            type(self.tip) is not str
            or len(self.tip) != 64
            or any(character not in "0123456789abcdef" for character in self.tip)
        ):
            raise SignerError("a signing service chain tip must be 64 lowercase hex characters")

    @property
    def address(self) -> str:
        return f"{self.host}:{self.port}"

    def encode(self) -> dict:
        return {
            "v": SIGNER_PROTOCOL_VERSION,
            "host": self.host,
            "port": self.port,
            "token": self.token.hex(),
            "pid": self.pid,
            "fingerprint": self.fingerprint,
            "height": self.height,
            "tip": self.tip,
        }

    @classmethod
    def parse(cls, payload) -> "SignerDescriptor":
        """Build from a descriptor document, refusing unknown or missing fields."""
        if type(payload) is not dict:
            raise SignerError("a signing-service descriptor must be a JSON object")
        fields = set(payload)
        expected = {"v", "host", "port", "token", "pid", "fingerprint", "height", "tip"}
        if fields != expected:
            missing = sorted(expected - fields)
            unknown = sorted(fields - expected)
            raise SignerError(
                "the signing-service descriptor does not carry exactly the fields this build "
                f"writes (missing {missing}, unknown {unknown}); refusing to guess"
            )
        version = _signer_integer(payload["v"], "the descriptor version")
        if version != SIGNER_PROTOCOL_VERSION:
            raise SignerError(
                f"the signing-service descriptor is version {version}; this build speaks "
                f"{SIGNER_PROTOCOL_VERSION}"
            )
        host = payload["host"]
        if type(host) is not str:
            raise SignerError("the signing-service descriptor host must be a string")
        host = _signer_loopback_host(host)
        token_text = payload["token"]
        if type(token_text) is not str:
            raise SignerError("the signing-service descriptor token must be a hex string")
        try:
            token = bytes.fromhex(token_text)
        except ValueError:
            raise SignerError(
                "the signing-service descriptor token is not valid hexadecimal"
            ) from None
        return cls(
            host=host,
            port=_signer_integer(payload["port"], "the descriptor port"),
            token=token,
            pid=_signer_integer(payload["pid"], "the descriptor pid"),
            fingerprint=payload["fingerprint"],
            height=_signer_integer(payload["height"], "the descriptor height"),
            tip=payload["tip"],
        )


def _write_owner_only_file(path: str | os.PathLike, data: bytes) -> None:
    """Atomically write `data` to `path`, mode 0600, replacing a previous copy.

    Separate from the keystore writer on purpose: a keystore must never be overwritten (W-3),
    while this descriptor is a per-run announcement and a restart must replace it.
    """
    final = Path(os.fspath(path))
    ensure_private_directory(final.parent)
    temporary = final.parent / f".{final.name}-tmp-{secrets.token_hex(8)}"
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0)
    descriptor = os.open(temporary, flags, 0o600)
    try:
        with os.fdopen(descriptor, "wb") as output:
            descriptor = -1
            output.write(data)
            output.flush()
            os.fsync(output.fileno())
        os.replace(temporary, final)
        _sync_directory(final.parent)
    except Exception:
        if descriptor >= 0:
            os.close(descriptor)
        try:
            temporary.unlink()
        except OSError:
            pass
        raise


def save_signer_descriptor(
    path: str | os.PathLike, descriptor: SignerDescriptor
) -> Path:
    """Publish a signing-service descriptor as a 0600, atomically replaced file."""
    if not isinstance(descriptor, SignerDescriptor):
        raise SignerError("a signing-service descriptor must be a SignerDescriptor")
    encoded = json.dumps(
        descriptor.encode(), sort_keys=True, separators=(",", ":")
    ).encode("utf-8")
    if len(encoded) > MAX_SIGNER_DESCRIPTOR_BYTES:
        raise SignerError(
            f"the signing-service descriptor is {len(encoded)} bytes, over the "
            f"{MAX_SIGNER_DESCRIPTOR_BYTES}-byte limit"
        )
    target = Path(path)
    _write_owner_only_file(target, encoded)
    return target


def load_signer_descriptor(path: str | os.PathLike) -> SignerDescriptor:
    """Read a signing-service descriptor, refusing a symlink, oversize or broad-mode file."""
    target = Path(path)
    try:
        if os.path.islink(target):
            raise SignerError(
                f"refusing to read a signing-service descriptor that is a symlink ({target})"
            )
        metadata = target.stat()
    except FileNotFoundError:
        raise SignerError(
            f"no signing-service descriptor at {target}. Start one with: signer"
        ) from None
    except OSError as error:
        raise SignerError(
            f"the signing-service descriptor at {target} could not be read ({error})"
        ) from None
    if not stat.S_ISREG(metadata.st_mode):
        raise SignerError(
            f"the signing-service descriptor at {target} is not a regular file"
        )
    if metadata.st_size > MAX_SIGNER_DESCRIPTOR_BYTES:
        raise SignerError(
            f"the signing-service descriptor at {target} is {metadata.st_size} bytes, over the "
            f"{MAX_SIGNER_DESCRIPTOR_BYTES}-byte limit"
        )
    if os.name != "nt" and stat.S_IMODE(metadata.st_mode) & 0o077:
        raise SignerError(
            f"the signing-service descriptor at {target} is readable by group/other. Its token "
            "is a signing capability: chmod 600 it, and start the service so it writes 0600"
        )
    try:
        raw = target.read_bytes()
    except OSError as error:
        raise SignerError(
            f"the signing-service descriptor at {target} could not be read ({error})"
        ) from None
    try:
        payload = json.loads(raw.decode("utf-8"))
    except UnicodeDecodeError:
        raise SignerError(
            f"the signing-service descriptor at {target} is not valid UTF-8"
        ) from None
    except json.JSONDecodeError:
        raise SignerError(
            f"the signing-service descriptor at {target} is not valid JSON"
        ) from None
    return SignerDescriptor.parse(payload)


def remove_signer_descriptor(path: str | os.PathLike) -> bool:
    """Delete a descriptor file if present. Returns False when it was not there."""
    target = Path(path)
    try:
        target.unlink()
    except FileNotFoundError:
        return False
    except OSError as error:
        raise SignerError(
            f"the signing-service descriptor at {target} could not be removed ({error})"
        ) from None
    _sync_directory(target.parent)
    return True


# ------------------------------------------------------------------ the wire protocol
def _signer_send_json(connection: socket.socket, payload: dict) -> None:
    """Send one length-prefixed JSON object (4-byte big-endian length)."""
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    connection.sendall(struct.pack(">I", len(encoded)) + encoded)


def _signer_recv_exact(connection: socket.socket, size: int, *, peer: str) -> bytes:
    chunks: list[bytes] = []
    remaining = size
    while remaining:
        chunk = connection.recv(min(remaining, 64 * 1024))
        if not chunk:
            raise SignerError(f"{peer} closed the connection mid-frame")
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


def _signer_recv_json(connection: socket.socket, limit: int, *, peer: str) -> dict:
    """Read one length-prefixed JSON object, refusing an empty or oversized frame."""
    length = struct.unpack(">I", _signer_recv_exact(connection, 4, peer=peer))[0]
    if length == 0:
        raise SignerError(f"{peer} sent an empty frame")
    if length > limit:
        raise SignerError(
            f"{peer} sent a {length}-byte frame, over the {limit}-byte limit"
        )
    body = _signer_recv_exact(connection, length, peer=peer)
    try:
        payload = json.loads(body.decode("utf-8"))
    except UnicodeDecodeError:
        raise SignerError(f"{peer} sent a frame that is not UTF-8") from None
    except json.JSONDecodeError:
        raise SignerError(f"{peer} sent a frame that is not JSON") from None
    if type(payload) is not dict:
        raise SignerError(f"{peer} sent a frame that is not a JSON object")
    return payload


def _signer_error(message: str, code: str) -> dict:
    """The one error shape both sides use; the message is bounded and never a traceback."""
    return {
        "v": SIGNER_PROTOCOL_VERSION,
        "ok": False,
        "code": code,
        "error": str(message)[:MAX_SIGNER_ERROR_CHARS],
    }


def _validated_signer_request(request) -> dict:
    """The envelope checks every request shares, before any operation is considered."""
    if type(request) is not dict:
        raise SignerError("a signing request must be a JSON object")
    version = request.get("v")
    if type(version) is not int or version != SIGNER_PROTOCOL_VERSION:
        raise SignerError(
            f"unsupported signing protocol version {version!r}; this build speaks "
            f"{SIGNER_PROTOCOL_VERSION}"
        )
    operation = request.get("op")
    if type(operation) is not str or not operation:
        raise SignerError("a signing request needs an `op` string")
    token = request.get("token")
    if type(token) is not str or not token:
        raise SignerError("a signing request needs the descriptor token")
    return request


# ------------------------------------------------------------------ the client
class SignerClient:
    """The node-side half of W-4: send terms, receive a signed public transaction.

    A client holds no spend secret. It can prove that a signature was produced elsewhere (the
    service returns its pid) and it fails closed: there is no local fallback in
    `Wallet._build_spend_with_signer`.
    """

    def __init__(
        self,
        descriptor: SignerDescriptor,
        *,
        timeout: float = SIGNER_DEFAULT_TIMEOUT,
    ) -> None:
        if not isinstance(descriptor, SignerDescriptor):
            raise SignerError(
                "a signing client needs a SignerDescriptor loaded from a running service"
            )
        if type(timeout) not in (int, float) or isinstance(timeout, bool) or timeout <= 0:
            raise SignerError("a signing-service timeout must be a positive number")
        self.descriptor = descriptor
        self.timeout = float(timeout)
        #: The last successful reply, kept for evidence and CLI output. Public data only.
        self.last_response: dict | None = None

    def request(self, request: dict) -> dict:
        """Send one request and return the reply; raise `SignerError` on any refusal."""
        payload = dict(request)
        payload.setdefault("v", SIGNER_PROTOCOL_VERSION)
        payload["token"] = self.descriptor.token.hex()
        try:
            with socket.create_connection(
                (self.descriptor.host, self.descriptor.port),
                timeout=SIGNER_CONNECT_TIMEOUT,
            ) as connection:
                connection.settimeout(self.timeout)
                _signer_send_json(connection, payload)
                answer = _signer_recv_json(
                    connection, SIGNER_MAX_RESPONSE_BYTES, peer="the signing service"
                )
        except OSError as error:
            raise SignerError(
                f"the signing service at {self.descriptor.address} is unreachable ({error}). "
                "Start it with: signer (or stop relying on it and use a local wallet)"
            ) from None
        if answer.get("v") != SIGNER_PROTOCOL_VERSION:
            raise SignerError(
                f"the signing service answered protocol version {answer.get('v')!r}, not "
                f"{SIGNER_PROTOCOL_VERSION}"
            )
        if answer.get("ok") is not True:
            message = answer.get("error")
            if type(message) is not str or not message:
                message = "the signing service refused the request without a reason"
            code = answer.get("code")
            prefix = f"{code}: " if type(code) is str and code else ""
            raise SignerError(prefix + message[:MAX_SIGNER_ERROR_CHARS])
        self.last_response = answer
        return answer

    def sign_spend(
        self,
        recipient: str,
        amount: int,
        fee: int,
        *,
        chain_tip: str | None = None,
    ) -> dict:
        """Ask for a signed transaction and return its `spend_to_wire` payload."""
        if type(recipient) is not str or not recipient:
            raise SignerError("a spend needs a recipient address")
        if len(recipient) > MAX_SIGNER_RECIPIENT_CHARS:
            raise SignerError(
                f"the recipient address is {len(recipient)} characters, over the "
                f"{MAX_SIGNER_RECIPIENT_CHARS}-character request limit"
            )
        amount = _signer_integer(amount, "a spend amount")
        fee = _signer_integer(fee, "a spend fee")
        if amount <= 0:
            raise SignerError("a spend amount must be positive")
        if fee < 0:
            raise SignerError("a spend fee cannot be negative")
        if chain_tip is not None:
            if (
                type(chain_tip) is not str
                or len(chain_tip) != 64
                or any(character not in "0123456789abcdef" for character in chain_tip)
            ):
                raise SignerError(
                    "a chain tip, when given, must be 64 lowercase hex characters"
                )
        answer = self.request(
            {
                "op": "sign_spend",
                "to": recipient,
                "amount": amount,
                "fee": fee,
                "chain_tip": chain_tip,
            }
        )
        payload = answer.get("payload")
        if type(payload) is not dict:
            raise SignerError(
                "the signing service answered success without a transaction payload"
            )
        return payload

    def status(self) -> dict:
        """Ask the service who it is. Used to check it holds the wallet we think it does."""
        return self.request({"op": "status"})


# ------------------------------------------------------------------ the service
class SignerService:
    """The process that holds the wallet and produces proofs for other processes.

    One instance per data directory: `start` refuses to publish a descriptor over one that a
    live service answers on, so two signers cannot both believe they own the wallet's spend
    path. The service is single-threaded on purpose -- one signing request at a time, because
    one wallet and one chain snapshot are shared -- and every request reloads the persisted
    chain, so it cannot sign against an anchor the node has already moved past.
    """

    def __init__(
        self,
        data_dir: str | os.PathLike,
        password: bytes,
        parameters: RS.Parameters,
        *,
        host: str = SIGNER_HOST,
        port: int = 0,
        descriptor_path: str | os.PathLike | None = None,
    ) -> None:
        self.data_dir = Path(data_dir)
        self.parameters = parameters
        self._host = _signer_loopback_host(host)
        self._port = _signer_integer(port, "a signing service port")
        if not 0 <= self._port <= 65_535:
            raise SignerError("a signing service port must be 0 or in 1..65535")
        self._descriptor_path = (
            Path(descriptor_path)
            if descriptor_path is not None
            else self.data_dir / SIGNER_DESCRIPTOR_FILE
        )
        self._token = secrets.token_bytes(SIGNER_TOKEN_BYTES)
        self._token_hex = self._token.hex().encode("ascii")
        self._lock = threading.Lock()
        self._stop = threading.Event()
        self._listener: socket.socket | None = None
        self._thread: threading.Thread | None = None
        self.descriptor: SignerDescriptor | None = None
        # The passphrase and the wallet text are local to this call; only the derived wallet is
        # kept. (Python cannot reliably zeroize the bytes, stated rather than pretended.)
        self._wallet = self._unlock_wallet(password)

    # ---------------------------------------------------------------- lifecycle
    @property
    def descriptor_path(self) -> Path:
        """Where this service publishes (or published) its endpoint and session token."""
        return self._descriptor_path

    def _unlock_wallet(self, password: bytes) -> Wallet:
        try:
            text = read_wallet_keystore(self.data_dir, password)
        except KeystoreError as error:
            raise SignerError(
                f"the signing service could not unlock the wallet: {error}"
            ) from None
        try:
            phrase, version = M.split_wallet_file(text)
            return Wallet.from_mnemonic(
                phrase, self.parameters, version or M.DERIVATION_VERSION
            )
        except (M.MnemonicError, ValueError) as error:
            raise SignerError(
                f"the signing service unlocked the wallet file but it is not a usable wallet "
                f"({error})"
            ) from None

    def _load_chain(self, *, check_state_root: bool = False):
        """Read the persisted chain; the caller either signs against it or refuses."""
        from . import store

        try:
            chain = store.load_chain(self.data_dir, self.parameters, None)
        except (OSError, ValueError) as error:
            raise SignerError(
                f"the signing service could not read the chain in {self.data_dir} ({error})"
            ) from None
        if chain is None:
            raise SignerError(
                f"there is no chain in {self.data_dir}: a signing service needs the ledger to "
                "choose ring members and the anchor's value classes. Start the node once"
            )
        if check_state_root and chain.blocks and chain.tip.state_root:
            if chain.state_root() != chain.tip.state_root:
                raise SignerError(
                    "the chain on disk does not match the state root its own last block "
                    "committed to; refusing to sign against a ledger no peer would accept"
                )
        return chain

    def _refuse_a_second_service(self) -> None:
        """Refuse to publish over a descriptor a live service still answers on."""
        if not self._descriptor_path.exists():
            return
        try:
            existing = load_signer_descriptor(self._descriptor_path)
        except SignerError:
            return  # unreadable or stale: the new service replaces it
        try:
            SignerClient(existing, timeout=2.0).status()
        except SignerError:
            return
        raise SignerError(
            f"another signing service is already listening on {existing.address} and answered "
            f"its status request (descriptor {self._descriptor_path}); one signer per data "
            "directory. Stop it first"
        )

    def start(self) -> SignerDescriptor:
        """Bind, publish the descriptor and start serving. Returns the descriptor."""
        if self._thread is not None:
            raise SignerError("this signing service is already started")
        self._refuse_a_second_service()
        chain = self._load_chain(check_state_root=True)
        listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            listener.bind((self._host, self._port))
            listener.listen(8)
            listener.settimeout(0.2)
        except OSError as error:
            listener.close()
            raise SignerError(
                f"the signing service could not listen on {self._host}:{self._port} ({error})"
            ) from None
        bound_port = int(listener.getsockname()[1])
        tip = chain.blocks[-1].block_hash().hex() if chain.blocks else None
        descriptor = SignerDescriptor(
            host=self._host,
            port=bound_port,
            token=self._token,
            pid=os.getpid(),
            fingerprint=self._wallet.fingerprint,
            height=chain.height,
            tip=tip,
        )
        try:
            save_signer_descriptor(self._descriptor_path, descriptor)
        except (OSError, SignerError) as error:
            listener.close()
            raise SignerError(
                f"the signing service could not publish its descriptor at "
                f"{self._descriptor_path} ({error}); no service is running"
            ) from None
        self._listener = listener
        self.descriptor = descriptor
        self._thread = threading.Thread(
            target=self._serve, name="radix-signer", daemon=True
        )
        self._thread.start()
        return descriptor

    def stop(self) -> None:
        """Stop serving and remove this run's descriptor (never another service's)."""
        self._stop.set()
        listener, self._listener = self._listener, None
        if listener is not None:
            try:
                listener.close()
            except OSError:
                pass
        thread, self._thread = self._thread, None
        if thread is not None:
            thread.join(timeout=5.0)
        descriptor = self.descriptor
        self.descriptor = None
        if descriptor is not None:
            try:
                current = load_signer_descriptor(self._descriptor_path)
            except SignerError:
                current = None
            if current is not None and current.pid == descriptor.pid:
                try:
                    remove_signer_descriptor(self._descriptor_path)
                except SignerError:
                    pass

    def wait(self) -> None:
        """Block until `stop` (or the process is interrupted)."""
        self._stop.wait()

    # ---------------------------------------------------------------- serving
    def _serve(self) -> None:
        while not self._stop.is_set():
            listener = self._listener
            if listener is None:
                return
            try:
                connection, _peer = listener.accept()
            except socket.timeout:
                continue
            except OSError:
                return  # the listener was closed by stop()
            try:
                connection.settimeout(SIGNER_IO_TIMEOUT)
                with connection:
                    try:
                        request = _signer_recv_json(
                            connection,
                            SIGNER_MAX_REQUEST_BYTES,
                            peer="the requesting process",
                        )
                    except SignerError as error:
                        _signer_send_json(connection, _signer_error(str(error), "bad_request"))
                        continue
                    _signer_send_json(connection, self.handle_request(request))
            except (OSError, SignerError):
                continue  # one dead or hostile connection must not stop the service

    def handle_request(self, request) -> dict:
        """Serve one request object. Returns a response object; never raises.

        Kept separate from the socket loop so the protocol, the token check and every refusal
        can be tested without a port.
        """
        try:
            request = _validated_signer_request(request)
        except SignerError as error:
            return _signer_error(str(error), "bad_request")
        token = request["token"].encode("utf-8", "surrogatepass")
        if not hmac.compare_digest(token, self._token_hex):
            return _signer_error(
                "the signing service rejected the request token; it comes from the descriptor "
                "the service wrote",
                "unauthorised",
            )
        operation = request["op"]
        try:
            if operation == "status":
                unknown = sorted(set(request) - _SIGNER_STATUS_FIELDS)
                if unknown:
                    return _signer_error(
                        f"unknown status request field(s) {unknown}", "bad_request"
                    )
                return {
                    "v": SIGNER_PROTOCOL_VERSION,
                    "ok": True,
                    "signer_pid": os.getpid(),
                    "fingerprint": self._wallet.fingerprint,
                    "description": "gram signing service (PLAN W-4)",
                }
            if operation == "sign_spend":
                unknown = sorted(set(request) - _SIGNER_SIGN_FIELDS)
                if unknown:
                    return _signer_error(
                        f"unknown sign_spend request field(s) {unknown}", "bad_request"
                    )
                return self._sign_spend(request)
            return _signer_error(
                f"unknown signing-service operation {operation!r}", "bad_request"
            )
        except SignerError as error:
            return _signer_error(str(error), "refused")
        except (WalletError, ValueError) as error:
            return _signer_error(f"the wallet could not sign that spend: {error}", "refused")
        except Exception:  # noqa: BLE001 - a service answers one bad request, it does not die
            return _signer_error(
                "the signing service failed to handle the request; nothing was signed",
                "internal",
            )

    def _sign_spend(self, request: dict) -> dict:
        recipient = request.get("to")
        if type(recipient) is not str or not recipient:
            return _signer_error("`to` must be a non-empty recipient address", "bad_request")
        if len(recipient) > MAX_SIGNER_RECIPIENT_CHARS:
            return _signer_error(
                f"the recipient address is {len(recipient)} characters, over the "
                f"{MAX_SIGNER_RECIPIENT_CHARS}-character limit",
                "bad_request",
            )
        try:
            amount = _signer_integer(request.get("amount"), "`amount`")
            fee = _signer_integer(request.get("fee"), "`fee`")
        except SignerError as error:
            return _signer_error(str(error), "bad_request")
        if amount <= 0:
            return _signer_error("`amount` must be positive", "bad_request")
        if fee < 0:
            return _signer_error("`fee` cannot be negative", "bad_request")
        requested_tip = request.get("chain_tip")
        if requested_tip is not None and type(requested_tip) is not str:
            return _signer_error("`chain_tip` must be a hex string or null", "bad_request")
        with self._lock:
            loading = time.monotonic()
            chain = self._load_chain()
            chain_load_ms = int((time.monotonic() - loading) * 1000)
            tip = chain.blocks[-1].block_hash().hex() if chain.blocks else None
            if requested_tip is not None and requested_tip != tip:
                return _signer_error(
                    f"the signing service's chain snapshot is at {tip or 'no tip'}, but the "
                    f"request expected {requested_tip}; it will not sign against a stale anchor. "
                    "The node has persisted a block since this request began: retry",
                    "refused",
                )
            started = time.monotonic()
            self._wallet.scan(chain)
            spend, indices = self._wallet.build_spend(chain, recipient, amount, fee)
            payload = C.spend_to_wire(spend, indices, pool=chain.pool)
            signed_ms = int((time.monotonic() - started) * 1000)
            return {
                "v": SIGNER_PROTOCOL_VERSION,
                "ok": True,
                "signer_pid": os.getpid(),
                "fingerprint": self._wallet.fingerprint,
                "height": chain.height,
                "tip": tip,
                "chain_load_ms": chain_load_ms,
                "signed_ms": signed_ms,
                "txid": C.transaction_id(payload).hex(),
                "payload": payload,
            }
