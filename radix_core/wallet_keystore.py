"""Encrypted wallet secret envelopes and an exclusive wallet-file lifecycle.

One construction protects two payloads:

* :func:`seal_wallet_keys_v1` -- the experimental-v1 ``WalletKeysV1`` record (spend secret and
  ML-KEM keypair) owned by the Candidate-A reference core;
* :func:`seal_secret_v1` -- an opaque, bounded secret (the testnet's BIP-39 recovery phrase), so
  a wallet whose key material is *not* ``WalletKeysV1`` can use the same envelope instead of a
  second, less-reviewed file format.

The construction is scrypt (N=2**15, r=8, p=1, 32-byte key) over the caller's password with a
fresh 16-byte salt, then AES-256-GCM with a fresh 96-bit nonce. The nonce is reserved in a
**persistent** :class:`AeadNonceRegistry` before the ciphertext is produced, so a key/nonce pair
reused by a repeating entropy source is refused rather than silently emitted. The secret
envelope records a one-byte KDF profile, authenticated as AAD, so a future cost-parameter change
is a new profile rather than a silent mis-derivation of an existing file.

What this is explicitly not: passwords are caller-provided (no password policy here), Python
cannot reliably zeroize secrets, and OS file permissions/backup policy remain the caller's
responsibility. A wrong password and a tampered ciphertext are cryptographically
indistinguishable and raise the same error, so callers must never treat that error as "the file
is empty, start fresh".
"""
from __future__ import annotations

import os
import stat
from collections.abc import Callable
from os import PathLike

from cryptography.exceptions import InvalidTag, UnsupportedAlgorithm
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

from .cryptography_backend import CryptographyMlKem768Provider
from .crypto import spend_public
from .encoding import decode_frame, frame
from .entropy import SYSTEM_ENTROPY, EntropySource, draw_aead_nonce_v1, draw_random_bytes
from .providers import AES256_KEY_BYTES, AeadNonceRegistry
from .wallet import WalletKeysV1

MAX_WALLET_PASSWORD_BYTES = 4_096
SALT_BYTES = 16
KEY_BYTES = AES256_KEY_BYTES
SCRYPT_N = 1 << 15
SCRYPT_R = 8
SCRYPT_P = 1

#: Largest file accepted as a wallet envelope, checked from the file's metadata before it is
#: read. The key envelope is ~1.4 KiB and the phrase envelope a few hundred bytes; 2048 leaves
#: room for both with framing and refuses a file big enough to be an entropy/CPU problem.
MAX_WALLET_FILE_BYTES = 2_048

#: The largest opaque secret :func:`seal_secret_v1` will carry. A 24-word BIP-39 phrase is at
#: most 256 bits of entropy encoded as ~154 UTF-8 bytes; 1 KiB leaves room for future recovery
#: payloads while keeping every envelope below ``MAX_WALLET_FILE_BYTES``.
MAX_WALLET_SECRET_BYTES = 1_024

#: Frame tags. The key envelope keeps its original tags so existing files stay readable.
_KEY_ENVELOPE_TAG = "radix/wallet-file/v1"
SECRET_FRAME_TAG = "radix/wallet-secret/v1"
SECRET_ENVELOPE_TAG = "radix/wallet-secret-file/v1"
_SECRET_AAD_TAG = "radix/wallet-secret-file-aad/v1"

#: KDF profile recorded in a secret envelope and bound as AAD. Profile 1 is exactly the scrypt
#: parameters above. A future parameter change must add a profile (and keep the old one
#: readable) instead of changing these constants under existing files.
KDF_PROFILE_SCRYPT_V1 = 1
SUPPORTED_KDF_PROFILES = (KDF_PROFILE_SCRYPT_V1,)


def _secret_frame(spend_secret: bytes, viewing_public_key: bytes, decapsulation_key: bytes) -> bytes:
    return frame(
        "radix/wallet-secrets/v1",
        (spend_secret, viewing_public_key, decapsulation_key),
    )


def _aad(salt: bytes) -> bytes:
    return frame("radix/wallet-file-aad/v1", (salt,))


def _secret_aad(salt: bytes, profile: bytes) -> bytes:
    return frame(_SECRET_AAD_TAG, (salt, profile))


def _password_bytes(password: bytes) -> None:
    if type(password) is not bytes or not password:
        raise ValueError("wallet password must be nonempty bytes")
    if len(password) > MAX_WALLET_PASSWORD_BYTES:
        raise ValueError(
            f"wallet password must not exceed {MAX_WALLET_PASSWORD_BYTES} bytes"
        )


def _derive_key(password: bytes, salt: bytes) -> bytes:
    try:
        return Scrypt(salt=salt, length=KEY_BYTES, n=SCRYPT_N, r=SCRYPT_R, p=SCRYPT_P).derive(password)
    except (ValueError, UnsupportedAlgorithm) as exc:
        raise WalletStoreError("wallet password KDF failed") from exc


class WalletStoreError(ValueError):
    """Wallet envelope is malformed, unauthenticated, or internally inconsistent."""


def _secret_payload(secret: bytes) -> bytes:
    """Frame an opaque secret, validating its bounded length before any KDF work."""
    if type(secret) is not bytes:
        raise ValueError("wallet secret must be bytes")
    if not 1 <= len(secret) <= MAX_WALLET_SECRET_BYTES:
        raise ValueError(
            f"wallet secret must be 1..{MAX_WALLET_SECRET_BYTES} bytes"
        )
    return frame(SECRET_FRAME_TAG, (secret,))


#: Exact size of the fixed part of a secret frame (magic/version/tag/count/length), used to
#: derive the plaintext-length bounds without trusting the caller's payload.
_SECRET_FRAME_OVERHEAD = len(frame(SECRET_FRAME_TAG, (b"",)))
_MAX_SECRET_PLAINTEXT_BYTES = _SECRET_FRAME_OVERHEAD + MAX_WALLET_SECRET_BYTES


def _seal_plaintext(
    plaintext: bytes,
    password: bytes,
    *,
    envelope_tag: str,
    aad_builder: Callable[[bytes, tuple[bytes, ...]], bytes],
    extra_fields: tuple[bytes, ...] = (),
    nonce_registry: AeadNonceRegistry,
    entropy_source: EntropySource = SYSTEM_ENTROPY,
) -> bytes:
    """The one sealing construction: persistent nonce burn, scrypt, AES-256-GCM, frame."""
    _password_bytes(password)
    # Exact type plus the unbound method: an isinstance check with a virtual call lets a
    # subclass report a persistent registry while reserving nothing, which would silently
    # disable the mandatory nonce-burn guard (AUDIT-3 regression test).
    if type(nonce_registry) is not AeadNonceRegistry or not nonce_registry.is_persistent:
        raise ValueError("wallet sealing requires a persistent AeadNonceRegistry")

    salt = draw_random_bytes(SALT_BYTES, entropy_source)
    nonce = draw_aead_nonce_v1(entropy_source)
    key = _derive_key(password, salt)
    AeadNonceRegistry.reserve(nonce_registry, key, nonce)
    aad = aad_builder(salt, extra_fields)
    try:
        ciphertext = AESGCM(key).encrypt(nonce, plaintext, aad)
    except (ValueError, UnsupportedAlgorithm) as exc:
        raise WalletStoreError("wallet encryption failed") from exc
    return frame(envelope_tag, (salt, nonce, ciphertext, *extra_fields))


def _open_plaintext(
    envelope: bytes,
    password: bytes,
    *,
    envelope_tag: str,
    field_lengths: tuple,
    aad_builder: Callable[[bytes, tuple[bytes, ...]], bytes],
) -> tuple[bytes, tuple[bytes, ...]]:
    """Authenticate/decrypt one envelope and return (plaintext, trailing extra fields)."""
    _password_bytes(password)
    try:
        fields = decode_frame(envelope, envelope_tag, field_lengths)
    except ValueError as exc:
        raise WalletStoreError("wallet envelope is malformed or noncanonical") from exc
    salt, nonce, ciphertext, *extra = fields
    key = _derive_key(password, salt)
    try:
        plaintext = AESGCM(key).decrypt(nonce, ciphertext, aad_builder(salt, tuple(extra)))
    except InvalidTag as exc:
        raise WalletStoreError("wallet password is incorrect or envelope authentication failed") from exc
    except (ValueError, UnsupportedAlgorithm) as exc:
        raise WalletStoreError("wallet decryption failed") from exc
    return plaintext, tuple(extra)


def seal_wallet_keys_v1(
    keys: WalletKeysV1,
    password: bytes,
    *,
    kem_provider: CryptographyMlKem768Provider,
    nonce_registry: AeadNonceRegistry,
    entropy_source: EntropySource = SYSTEM_ENTROPY,
) -> bytes:
    """Encrypt wallet secrets; requires a durable nonce registry and burns use first."""
    _password_bytes(password)
    # Exact type plus the unbound method: an isinstance check with a virtual call
    # lets a subclass report a persistent registry while reserving nothing, which
    # would silently disable the mandatory nonce-burn guard.
    if type(nonce_registry) is not AeadNonceRegistry or not nonce_registry.is_persistent:
        raise ValueError("wallet sealing requires a persistent AeadNonceRegistry")
    if type(keys) is not WalletKeysV1:
        raise ValueError("wallet keys must be a WalletKeysV1 record")
    if type(keys.spend_secret) is not bytes or len(keys.spend_secret) != 64:
        raise ValueError("spend secret must be exactly 64 bytes")
    if spend_public(keys.spend_secret) != keys.spend_public_key:
        raise ValueError("wallet spend public key does not match its secret")
    try:
        kem_provider.validate_keypair(keys.viewing_public_key, keys.decapsulation_key)
    except (TypeError, ValueError) as exc:
        raise ValueError("wallet ML-KEM keypair is invalid") from exc

    plaintext = _secret_frame(keys.spend_secret, keys.viewing_public_key, keys.decapsulation_key)
    return _seal_plaintext(
        plaintext,
        password,
        envelope_tag=_KEY_ENVELOPE_TAG,
        aad_builder=lambda salt, extra: _aad(salt),
        nonce_registry=nonce_registry,
        entropy_source=entropy_source,
    )


def open_wallet_keys_v1(
    envelope: bytes,
    password: bytes,
    *,
    kem_provider: CryptographyMlKem768Provider,
) -> WalletKeysV1:
    """Authenticate/decrypt an envelope and revalidate its KEM pair."""
    plaintext_length = len(_secret_frame(b"s" * 64, b"p" * 1184, b"d" * 64))
    plaintext, _extra = _open_plaintext(
        envelope,
        password,
        envelope_tag=_KEY_ENVELOPE_TAG,
        field_lengths=(SALT_BYTES, 12, plaintext_length + 16),
        aad_builder=lambda salt, extra: _aad(salt),
    )
    if len(plaintext) != plaintext_length:  # pragma: no cover - decode_frame enforces the size
        raise WalletStoreError("wallet envelope is malformed or noncanonical")
    try:
        spend_secret, viewing_public_key, decapsulation_key = decode_frame(
            plaintext,
            "radix/wallet-secrets/v1",
            (64, 1184, 64),
        )
        spend_public_key = spend_public(spend_secret)
        kem_provider.validate_keypair(viewing_public_key, decapsulation_key)
        return WalletKeysV1(
            spend_secret=spend_secret,
            spend_public_key=spend_public_key,
            viewing_public_key=viewing_public_key,
            decapsulation_key=decapsulation_key,
        )
    except (TypeError, ValueError) as exc:
        raise WalletStoreError("decrypted wallet keys are inconsistent or invalid") from exc


def seal_secret_v1(
    secret: bytes,
    password: bytes,
    *,
    nonce_registry: AeadNonceRegistry,
    entropy_source: EntropySource = SYSTEM_ENTROPY,
) -> bytes:
    """Encrypt one opaque bounded secret under the wallet-file envelope.

    This is the non-``WalletKeysV1`` entry point (the testnet mnemonic): same KDF, cipher,
    nonce discipline and framing as :func:`seal_wallet_keys_v1`, with the payload bounded to
    ``MAX_WALLET_SECRET_BYTES``.
    """
    plaintext = _secret_payload(secret)
    return _seal_plaintext(
        plaintext,
        password,
        envelope_tag=SECRET_ENVELOPE_TAG,
        aad_builder=lambda salt, extra: _secret_aad(salt, extra[0]),
        extra_fields=(bytes((KDF_PROFILE_SCRYPT_V1,)),),
        nonce_registry=nonce_registry,
        entropy_source=entropy_source,
    )


def open_secret_v1(envelope: bytes, password: bytes) -> bytes:
    """Authenticate/decrypt a secret envelope, or raise ``WalletStoreError``.

    The recorded KDF profile is checked **before** any key derivation: an envelope written by
    a future build that uses different parameters fails as "unsupported", not as a wrong
    password.
    """
    _password_bytes(password)
    try:
        salt, nonce, ciphertext, profile = decode_frame(
            envelope,
            SECRET_ENVELOPE_TAG,
            (SALT_BYTES, 12, (16, 16 + _MAX_SECRET_PLAINTEXT_BYTES), 1),
        )
    except ValueError as exc:
        raise WalletStoreError("wallet envelope is malformed or noncanonical") from exc
    if profile[0] not in SUPPORTED_KDF_PROFILES:
        raise WalletStoreError(
            "wallet file uses an unsupported key-derivation profile; this build cannot open it"
        )
    key = _derive_key(password, salt)
    try:
        plaintext = AESGCM(key).decrypt(nonce, ciphertext, _secret_aad(salt, profile))
    except InvalidTag as exc:
        raise WalletStoreError("wallet password is incorrect or envelope authentication failed") from exc
    except (ValueError, UnsupportedAlgorithm) as exc:
        raise WalletStoreError("wallet decryption failed") from exc
    try:
        (secret,) = decode_frame(
            plaintext,
            SECRET_FRAME_TAG,
            ((1, MAX_WALLET_SECRET_BYTES),),
        )
    except ValueError as exc:
        raise WalletStoreError("decrypted wallet secret is malformed or inconsistent") from exc
    return secret


def _refuse_symlink(path: str | PathLike[str]) -> None:
    """Refuse a symlinked wallet path before opening it.

    ``O_NOFOLLOW`` already does this on POSIX; it is 0 on Windows, so this check is the only
    protection there. It cannot close the race on a directory another user can write, which is
    why the data directory itself must not be shared.
    """
    try:
        linked = os.path.islink(path)
    except (OSError, ValueError):  # pragma: no cover - exotic filesystem/path
        return
    if linked:
        raise WalletStoreError("refusing to use a symlink as a wallet file")


def _sync_parent(path: str | PathLike[str]) -> None:
    """Best-effort directory fsync so a created file survives a crash after success.

    On Windows a directory cannot be opened for fsync; the platform's rename/journal guarantees
    are what there is. Failure to sync is not turned into an error: the file is written, and
    refusing to report success after a best-effort durability step would be worse.
    """
    if os.name == "nt":
        return
    parent = os.path.dirname(os.path.abspath(os.fspath(path))) or "."
    try:
        descriptor = os.open(parent, os.O_RDONLY)
    except OSError:  # pragma: no cover - location-dependent
        return
    try:
        os.fsync(descriptor)
    except OSError:  # pragma: no cover - some filesystems reject fsync on a directory
        return
    finally:
        os.close(descriptor)


def _write_envelope_file(path: str | PathLike[str], envelope: bytes) -> None:
    """Create ``path`` exclusively with the envelope, 0600, fsynced; never overwrite."""
    _refuse_symlink(path)
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0)
    flags |= getattr(os, "O_NOFOLLOW", 0)
    descriptor = os.open(path, flags, 0o600)
    try:
        with os.fdopen(descriptor, "wb") as output:
            descriptor = -1
            output.write(envelope)
            output.flush()
            os.fsync(output.fileno())
        _sync_parent(path)
    except Exception:
        if descriptor >= 0:
            os.close(descriptor)
        try:
            os.unlink(path)
        except OSError:
            pass
        raise


def _read_envelope_file(path: str | PathLike[str]) -> bytes:
    """Read one bounded regular wallet file, rejecting symlinks and oversized files."""
    _refuse_symlink(path)
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0)
    flags |= getattr(os, "O_NOFOLLOW", 0)
    descriptor = os.open(path, flags)
    try:
        metadata = os.fstat(descriptor)
        if not stat.S_ISREG(metadata.st_mode) or metadata.st_size > MAX_WALLET_FILE_BYTES:
            raise WalletStoreError(
                f"wallet file must be a regular file no larger than "
                f"{MAX_WALLET_FILE_BYTES} bytes"
            )
        with os.fdopen(descriptor, "rb") as source:
            descriptor = -1
            envelope = source.read(MAX_WALLET_FILE_BYTES + 1)
    finally:
        if descriptor >= 0:
            os.close(descriptor)
    if len(envelope) > MAX_WALLET_FILE_BYTES:
        raise WalletStoreError(
            f"wallet file exceeds the {MAX_WALLET_FILE_BYTES}-byte limit"
        )
    return envelope


def save_wallet_file_v1(
    path: str | PathLike[str],
    keys: WalletKeysV1,
    password: bytes,
    *,
    kem_provider: CryptographyMlKem768Provider,
    nonce_registry: AeadNonceRegistry,
    entropy_source: EntropySource = SYSTEM_ENTROPY,
) -> None:
    """Create a new encrypted wallet file; never overwrite an existing file."""
    envelope = seal_wallet_keys_v1(
        keys,
        password,
        kem_provider=kem_provider,
        nonce_registry=nonce_registry,
        entropy_source=entropy_source,
    )
    _write_envelope_file(path, envelope)


def load_wallet_file_v1(
    path: str | PathLike[str],
    password: bytes,
    *,
    kem_provider: CryptographyMlKem768Provider,
) -> WalletKeysV1:
    """Read a bounded regular file and open the authenticated wallet envelope."""
    return open_wallet_keys_v1(
        _read_envelope_file(path),
        password,
        kem_provider=kem_provider,
    )


def save_secret_file_v1(
    path: str | PathLike[str],
    secret: bytes,
    password: bytes,
    *,
    nonce_registry: AeadNonceRegistry,
    entropy_source: EntropySource = SYSTEM_ENTROPY,
) -> None:
    """Create a new encrypted secret file; never overwrite an existing file."""
    envelope = seal_secret_v1(
        secret,
        password,
        nonce_registry=nonce_registry,
        entropy_source=entropy_source,
    )
    _write_envelope_file(path, envelope)


def load_secret_file_v1(
    path: str | PathLike[str],
    password: bytes,
) -> bytes:
    """Read a bounded regular file and open its authenticated secret envelope."""
    return open_secret_v1(_read_envelope_file(path), password)
