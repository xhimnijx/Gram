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
"""

from __future__ import annotations

import hashlib
import os
import secrets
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
    WalletStoreError,
    load_secret_file_v1,
    open_secret_v1,
    save_secret_file_v1,
    seal_secret_v1,
)

from . import address as A
from . import mnemonic as M
from . import stealth as ST
from . import tagged as T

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
    secret: tuple
    public: tuple
    parameters: RS.Parameters
    #: The FIPS 203 seed of the viewing keypair. Scanning needs it; it is derived from the wallet
    #: seed (see `stealth.derive_view_secret`) so a wallet restored from its phrase still finds
    #: its notes. The viewing key cannot spend anything on its own.
    view_secret: bytes = b""
    notes: list[OwnedNote] = field(default_factory=list)
    _view_public: bytes | None = field(default=None, repr=False, compare=False)
    _meta: ST.MetaAddress | None = field(default=None, repr=False, compare=False)
    _meta_address: str | None = field(default=None, repr=False, compare=False)
    _tag: bytes | None = field(default=None, repr=False, compare=False)

    def tag(self) -> bytes:
        """This account's static spend tag `A'·k`, derived once (~32 ms) and cached.

        Only the pre-C-8 notes use it; a one-time note has its own tag. It is cached because the
        tag is a function of the key, not of the note, and a scan used to recompute it per note.
        """
        if self._tag is None:
            self._tag = tag_of(self.secret, self.parameters)
        return self._tag

    def view_public(self) -> bytes:
        """The ML-KEM-768 viewing public key, derived on first use (~14 ms) and cached."""
        if self._view_public is None:
            self._view_public = ST.view_public_key(self.view_secret)
        return self._view_public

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

    seed: bytes
    parameters: RS.Parameters
    accounts: list[Account] = field(default_factory=list)
    #: The phrase this wallet came from, when it came from one. The bare BIP-39 words: the
    #: derivation version is `version`, because the phrase alone cannot say which derivation
    #: produced the seed (`mnemonic.format_wallet_file` records the pair in a file).
    phrase: str | None = None
    #: Which derivation produced the seed; bumping it keeps old phrases working.
    version: str = "v1"
    #: Hints already resolved, keyed by output id: the `_Detected` record, or None for a hint that
    #: authenticated but was not ours. Caching the negative result is what stops a payer that knows
    #: the published viewing key from making every scan pay an ownership check.
    _detected: dict = field(default_factory=dict, repr=False)
    #: Counters from the most recent `scan`. Measured costs, not estimates.
    last_scan_cost: dict = field(default_factory=dict, repr=False)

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
                shared = ST.open_hint(account.view_secret, note.hint)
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
          (~0.2 ms) -- the cheap filter that a foreign viewing key fails;
        * a hinted note that authenticates: one ownership check (a matrix-vector product,
          ~130 ms) plus one tag (~32 ms), cached by output id, so a wallet pays it once per note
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
        for identifier, note in chain.outputs.items():
            outputs += 1
            cost["outputs"] += 1
            if note.hint:
                cost["hinted"] += 1
                owned = self._open_hint_note(identifier, note, spent, cost)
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

    def _open_hint_note(self, identifier: bytes, note: Output, spent, cost: dict) -> OwnedNote | None:
        """Resolve one hinted note to an owned note, or `None`. Uses and fills the cache."""
        if identifier in self._detected:
            cost["cached"] += 1
            cached = self._detected[identifier]
            if cached is None or cached.tag in spent:
                return None
            return OwnedNote(
                output=note, secret=cached.secret, account=cached.account, tag=cached.tag
            )
        for account in self.accounts:
            shared = ST.open_hint(account.view_secret, note.hint)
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
            return OwnedNote(output=note, secret=secret, account=account.index, tag=tag)
        # The hint was not sealed to any of this wallet's viewing keys.
        self._detected[identifier] = None
        return None

    @property
    def balance(self) -> int:
        return sum(account.balance for account in self.accounts)

    def spendable_note(self, amount: int, fee: int) -> OwnedNote:
        """The note a spend of `amount + fee` should use.

        Exact match first, then the smallest covering note account by account -- the same order
        the pre-C-8 wallet used, so coin selection did not change with the addressing change.
        """
        for account in self.accounts:
            for note in account.notes:
                if note.value == amount + fee:
                    return note
        for account in self.accounts:
            for note in sorted(account.notes, key=lambda entry: entry.value):
                if note.value > amount + fee:
                    return note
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
    def _outputs_for(
        self,
        target: Recipient,
        amount: int,
        fee: int,
        note_value: int,
        source_account: int,
        change_account: int | None = None,
    ) -> tuple[Output, ...]:
        """The payment and change outputs for a spend of one note.

        Shared by `build_spend` and `build_replacement`, so a replacement cannot pay change under a
        different rule than an ordinary spend -- the change account cycling, the meta-address
        payment and the C-8 hint are decided once. Raises `WalletError` rather than letting an
        unaffordable amount reach the prover.
        """
        if amount <= 0:
            raise WalletError("the amount must be positive")
        change_value = note_value - amount - fee
        if change_value < 0:
            raise WalletError(
                f"the amount {amount} plus the fee {fee} is more than the note's value "
                f"{note_value}"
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
                index = source_account if change_account is None else change_account
                if not 0 <= index < len(self.accounts):
                    raise WalletError(f"there is no change account {index}")
                change = ST.make_payment(self.accounts[index].meta(), self.parameters)
                outputs.append(Output(key=change.public, value=change_value, hint=change.hint))
            else:
                index = (
                    change_account
                    if change_account is not None
                    else (source_account + 1) % len(self.accounts)
                )
                if not 0 <= index < len(self.accounts):
                    raise WalletError(f"there is no change account {index}")
                outputs.append(Output(key=self.accounts[index].public, value=change_value))
        return tuple(outputs)

    def _note_for_transaction(self, chain, payload: dict) -> OwnedNote:
        """The note this wallet owns whose spend tag the wire transaction reveals.

        A pending spend has not spent anything: its tag is in the node's mempool, not in
        `chain.spent_tags`, so a scan still lists the note. That is what makes replacement possible
        at all -- the wallet must be able to sign the same note again.

        Only owned notes are considered, so a transaction this wallet did not build (or cannot
        spend) is refused rather than half-replaced.
        """
        from . import chain as C

        tags = set(C.payload_tags(payload))
        if not tags:
            raise WalletError(
                "that transaction carries no tags, so this wallet cannot tell which note it "
                "spends and cannot build a replacement for it"
            )
        self.scan(chain)
        for account in self.accounts:
            for note in account.notes:
                if note.tag in tags:
                    return note
        raise WalletError(
            "no note this wallet owns has the tag that transaction spends, so this wallet cannot "
            "replace it. Build the replacement with the wallet that owns the note and submit it "
            "with `replace --tx <file>`"
        )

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

        The new spend spends **the same note** -- the tag is a function of the secret, so signing
        the same note again reproduces the original's tag exactly -- pays the same `input_values`,
        and moves the difference into the fee. That is the only shape the chain accepts as a
        replacement: same tags, same inputs, strictly higher fee (`Chain.replace`).

        The recipient and amount are the replacement's own: a payment can be corrected (lower
        change, different recipient) and a cancellation passes the sender's own address. The C-8
        output and change rules are the ones `build_spend` uses -- `_outputs_for` is shared.

        This build's wallet signs one input per spend (PLAN W-1 is open), so a multi-input
        transaction is refused with that reason rather than silently rebuilt as one input.
        """
        original_fee = int(original.get("fee", 0))
        if fee <= original_fee:
            raise WalletError(
                f"a replacement must pay a strictly higher fee than the {original_fee} atom(s) "
                f"the pending transaction pays; {fee} is not higher. The chain would refuse it"
            )
        if len(original.get("tags") or ()) > 1 or len(original.get("input_values") or ()) > 1:
            raise WalletError(
                "this build's wallet signs one input per transaction (PLAN W-1 is open), so it "
                "cannot rebuild a multi-input spend. Build the replacement with an external "
                "wallet and submit it with `replace --tx <file>`"
            )
        # Raises if the note is not this wallet's; also refreshes the notes against the chain.
        note = self._note_for_transaction(chain, original)
        # Validated before the ring and the prover: a mistyped recipient must not cost a proof.
        target = self.parse_recipient(recipient)
        outputs = self._outputs_for(
            target, amount, fee, note.value, note.account, change_account
        )

        # The zero-knowledge masks come from this generator. A predictable mask reveals
        # the secret it was meant to hide, so the default must be cryptographic.
        generator = rng or csprng.fresh()
        # Positions are local: `ring_for` samples this node's pool and the keys are resolved here,
        # but the transaction references the keys by hash, never by these positions (PLAN S-4).
        indices = chain.ring_for(note.key, generator)
        ring_keys = tuple(chain.pool[index] for index in indices)
        spend = T.build_tagged_spend(
            self.parameters,
            secrets=(note.secret,),
            publics=(note.key,),
            rings=(ring_keys,),
            input_values=(note.value,),
            outputs=outputs,
            fee=fee,
            anchor=chain.anchor,
            rng=generator,
        )
        return spend, (indices,)

    def cancel_spend(
        self,
        chain,
        original: dict,
        fee: int,
        rng: random.Random | None = None,
    ) -> tuple[T.TaggedSpend, tuple[tuple[int, ...], ...]]:
        """Build the cancellation of a pending spend: spend the same note back to this wallet.

        A blockchain cannot retract a submitted transaction: only a block spends a tag, and a
        pending transaction has spent nothing yet, so there is no "remove from the mempool"
        operation that other nodes would honour. In this chain -- where a spend is a tagged ring
        signature and the tag belongs to the key, not the note -- the only meaningful cancellation
        is a **replacement whose output pays the sender again**. If it is mined, the value comes
        back (less the higher fee) and the original's tag is consumed by this transaction instead.

        The amount is the whole note minus the fee, paid to the account that owns the note through
        its published meta-address, so the returned funds stay spendable by the same account.
        """
        original_fee = int(original.get("fee", 0))
        if fee <= original_fee:
            raise WalletError(
                f"a cancellation must pay a strictly higher fee than the {original_fee} atom(s) "
                f"the pending transaction pays; {fee} is not higher"
            )
        note = self._note_for_transaction(chain, original)
        account = self.accounts[note.account]
        amount = note.value - fee
        if amount <= 0:
            raise WalletError(
                f"the fee {fee} is not smaller than the pending note's value {note.value}, so "
                "this cancellation would create no output and burn the whole note"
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
        """Build a tagged spend from one note. The slow part: 1-2 minutes.

        If the recipient is a meta-address (C-8), the output pays a **fresh** one-time key and
        carries the hint that lets the recipient's viewing key find it; the change goes to the
        sender's own meta-address for the same account, so the account keeps a spendable note
        instead of being burned by its tag.

        If the recipient is a plain address, the output pays it directly and change cycles to the
        next account, exactly as before C-8. That path is retained for compatibility -- existing
        addresses and funds must keep working -- and it is linkable by construction.

        The returned second value is this node's local pool positions for the ring: it is how the
        wallet reaches the keys to sign over and it never crosses the wire. The transaction that
        results references each member by key hash (PLAN S-4), so a peer whose pool holds the same
        keys in a different order accepts it.
        """
        if amount <= 0:
            raise WalletError("the amount must be positive")
        self.scan(chain)
        source = self.spendable_note(amount, fee)
        note = source.output
        # Validated before the ring and the prover: a mistyped recipient must not cost a proof.
        target = self.parse_recipient(recipient)
        outputs = self._outputs_for(
            target, amount, fee, note.value, source.account, change_account
        )

        # The zero-knowledge masks come from this generator. A predictable mask reveals
        # the secret it was meant to hide, so the default must be cryptographic.
        generator = rng or csprng.fresh()
        # Positions are local: `ring_for` samples this node's pool and the keys are resolved here,
        # but the transaction references the keys by hash, never by these positions (PLAN S-4).
        indices = chain.ring_for(note.key, generator)
        ring_keys = tuple(chain.pool[index] for index in indices)
        spend = T.build_tagged_spend(
            self.parameters,
            secrets=(source.secret,),
            publics=(note.key,),
            rings=(ring_keys,),
            input_values=(note.value,),
            outputs=outputs,
            fee=fee,
            anchor=chain.anchor,
            rng=generator,
            # The value classes at the anchor (PLAN P0-1): the proof is built over the
            # value-adjusted ring, so the declared input value is bound to the note being
            # spent. A member holding the declared value is unchanged; every other member
            # (all the decoys) is shifted so it cannot be opened for this value.
            note_values=chain.note_values(),
        )
        return spend, (indices,)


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
    directory = Path(data_dir)
    directory.mkdir(parents=True, exist_ok=True)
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
    directory = Path(data_dir)
    directory.mkdir(parents=True, exist_ok=True)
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
