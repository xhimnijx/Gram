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

from radix_core.candidate_b.lattice import csprng
import random
from dataclasses import dataclass, field

from radix_core.candidate_b.lattice import ring, ring_signature as RS
from radix_core.candidate_b.lattice.params import SMILE, SmileParameters
from radix_core.candidate_b.lattice.spend import Output

from . import address as A
from . import mnemonic as M
from . import stealth as ST
from . import tagged as T

#: The testnet prefix, without the separator. `A.address_of` writes the full versioned
#: format; this constant remains for display helpers such as `Account.short`.
ADDRESS_PREFIX = A.NETWORK_PREFIXES[A.DEFAULT_NETWORK]
ACCOUNTS = 4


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


@dataclass
class Wallet:
    """A seed, a set of accounts, and the notes each account can spend.

    The seed comes from a mnemonic phrase (see `mnemonic.py`), so a wallet is
    portable: the same twelve words rebuild the same four accounts on any device.
    """

    seed: bytes
    parameters: RS.Parameters
    accounts: list[Account] = field(default_factory=list)
    #: The phrase this wallet came from, when it came from one.
    phrase: str | None = None
    #: Which derivation produced the seed; bumping it keeps old phrases working.
    version: str = "v1"
    #: Hints already resolved, keyed by output id: the `_Detected` record, or None for a hint that
    #: authenticated but was not ours. Caching the negative result is what stops a payer that knows
    #: the published viewing key from making every scan pay an ownership check.
    _detected: dict = field(default_factory=dict, repr=False)
    #: Counters from the most recent `scan`. Measured costs, not estimates.
    last_scan_cost: dict = field(default_factory=dict, repr=False)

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
        """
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
        for identifier, note in chain.outputs.items():
            cost["outputs"] += 1
            if note.hint:
                cost["hinted"] += 1
                owned = self._open_hint_note(identifier, note, spent, cost)
                if owned is not None:
                    self.accounts[owned.account].notes.append(owned)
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
                    cost["plain"] += 1
                break
        self.last_scan_cost = cost
        return sum(len(account.notes) for account in self.accounts)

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
        """
        if amount <= 0:
            raise WalletError("the amount must be positive")
        self.scan(chain)
        source = self.spendable_note(amount, fee)
        note = source.output
        change_value = note.value - amount - fee
        # Validated before the ring and the prover: a mistyped recipient must not cost a proof.
        target = self.parse_recipient(recipient)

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
                index = source.account if change_account is None else change_account
                if not 0 <= index < len(self.accounts):
                    raise WalletError(f"there is no change account {index}")
                change = ST.make_payment(self.accounts[index].meta(), self.parameters)
                outputs.append(Output(key=change.public, value=change_value, hint=change.hint))
            else:
                index = (
                    change_account
                    if change_account is not None
                    else (source.account + 1) % len(self.accounts)
                )
                if not 0 <= index < len(self.accounts):
                    raise WalletError(f"there is no change account {index}")
                outputs.append(Output(key=self.accounts[index].public, value=change_value))

        # The zero-knowledge masks come from this generator. A predictable mask reveals
        # the secret it was meant to hide, so the default must be cryptographic.
        generator = rng or csprng.fresh()
        indices = chain.ring_for(note.key, generator)
        ring_keys = tuple(chain.pool[index] for index in indices)
        spend = T.build_tagged_spend(
            self.parameters,
            secrets=(source.secret,),
            publics=(note.key,),
            rings=(ring_keys,),
            input_values=(note.value,),
            outputs=tuple(outputs),
            fee=fee,
            anchor=chain.anchor,
            rng=generator,
        )
        return spend, (indices,)
