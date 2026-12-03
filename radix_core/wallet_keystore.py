"""Encrypted wallet secret envelopes and an exclusive wallet-file lifecycle.

One construction protects two payloads:

* :func:`seal_wallet_keys_v1` -- the experimental-v1 ``WalletKeysV1`` record (spend secret and
  ML-KEM keypair) owned by the Candidate-A reference core;
* :func:`seal_secret_v1` -- an opaque, bounded secret (the testnet's BIP-39 recovery phrase), so
  a wallet whose key material is *not* ``WalletKeysV1`` can use the same envelope instead of a
  second, less-reviewed file format.

The construction is scrypt over the caller's password with a 32-byte key: **profile 2** (what new
envelopes are written with) uses N=2**17, r=8, p=1 (128 MiB); **profile 1** (N=2**15) is legacy
read-only and is only ever opened for a file that explicitly names it. A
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

PLAN W-4 appended a second, separate mechanism at the end of this module: the **OS keystore**
(`protect_os_passphrase` / `unprotect_os_passphrase` and the file wrappers). It does not replace
the envelope; it protects the *passphrase that opens* the envelope, on Windows through DPAPI. The
two are used together -- `wallet.keystore` stays the W-3 file, and
`wallet-passphrase.dpapi` is an optional per-user copy of the passphrase -- and neither weakens
the other. See `docs/W-4-OS-KEYSTORE-AND-SIGNER.md`.
"""
from __future__ import annotations

import os
import secrets
import stat
import sys
from collections.abc import Callable
from os import PathLike
from pathlib import Path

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
#: Profile 1: the original parameters. Kept so existing files stay readable; it is no longer what new
#: envelopes are written with.
SCRYPT_N = 1 << 15
SCRYPT_R = 8
SCRYPT_P = 1
#: Profile 2 (C-10 M4): 128 MiB of memory, which is the current guidance for scrypt and four times the
#: original cost. Measured ~305 ms per derivation on the development machine; an unlock is a rare
#: operation, so the cost is paid where it belongs.
SCRYPT_V2_N = 1 << 17

_KDF_PROFILE_SCRYPT_V1 = 1
_KDF_PROFILE_SCRYPT_V2 = 2
#: The profile new envelopes are sealed with.
CURRENT_KDF_PROFILE = _KDF_PROFILE_SCRYPT_V2
#: Profiles this build can read. Adding one is a new constant and a branch in `_derive_key`; the
#: envelope carries the byte, so an old build says "unsupported" instead of deriving the wrong key.
SUPPORTED_KDF_PROFILES = (_KDF_PROFILE_SCRYPT_V1, _KDF_PROFILE_SCRYPT_V2)
_SCRYPT_N_BY_PROFILE = {
    _KDF_PROFILE_SCRYPT_V1: SCRYPT_N,
    _KDF_PROFILE_SCRYPT_V2: SCRYPT_V2_N,
}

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
#: Kept name for callers that used it before the profile change; the profile list is above.
KDF_PROFILE_SCRYPT_V1 = _KDF_PROFILE_SCRYPT_V1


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


def _derive_key(password: bytes, salt: bytes, profile: int | None = None) -> bytes:
    """Derive the envelope key under `profile` (default: the current one).

    The profile is part of the file and part of the AAD, so it is authenticated: an envelope whose
    profile byte was changed fails authentication rather than deriving a different key that
    happens to decrypt.
    """
    profile = CURRENT_KDF_PROFILE if profile is None else profile
    n = _SCRYPT_N_BY_PROFILE.get(profile)
    if n is None:
        raise WalletStoreError(
            "wallet file uses an unsupported key-derivation profile; this build cannot open it"
        )
    try:
        return Scrypt(salt=salt, length=KEY_BYTES, n=n, r=SCRYPT_R, p=SCRYPT_P).derive(password)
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
    kdf_profile: int | None = None,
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
    key = _derive_key(password, salt, CURRENT_KDF_PROFILE if kdf_profile is None else kdf_profile)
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
    kdf_profile: int | None = None,
    profile_from_extra: bool = False,
) -> tuple[bytes, tuple[bytes, ...]]:
    """Authenticate/decrypt one envelope and return (plaintext, trailing extra fields).

    `profile_from_extra` reads the one-byte KDF profile out of the envelope (the layout every
    envelope written since C-10 M4 uses). Otherwise `kdf_profile` applies -- the legacy layout
    carries no byte, and those files were written under profile 1.
    """
    _password_bytes(password)
    try:
        fields = decode_frame(envelope, envelope_tag, field_lengths)
    except ValueError as exc:
        raise WalletStoreError("wallet envelope is malformed or noncanonical") from exc
    salt, nonce, ciphertext, *extra = fields
    if profile_from_extra:
        profile = extra[0][0]
        if profile not in SUPPORTED_KDF_PROFILES:
            raise WalletStoreError(
                "wallet file uses an unsupported key-derivation profile; this build cannot open it"
            )
    else:
        profile = CURRENT_KDF_PROFILE if kdf_profile is None else kdf_profile
    key = _derive_key(password, salt, profile)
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
        # The AAD deliberately stays `_aad(salt)` rather than growing a profile field: a changed
        # profile byte derives a different key, so the GCM tag already fails before any plaintext
        # is released. Keeping the AAD stable is what lets a three-field legacy envelope be read
        # with the same builder.
        aad_builder=lambda salt, extra: _aad(salt),
        # C-10 M4: the profile byte is part of the envelope, so an old build refuses it as
        # "unsupported" instead of deriving the wrong key.
        extra_fields=(bytes((CURRENT_KDF_PROFILE,)),),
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
    # The current layout carries the KDF profile as a fourth field; files written before C-10 M4
    # have three. Try the current layout first and fall back, so the upgrade does not strand a
    # single existing wallet.
    try:
        plaintext, _extra = _open_plaintext(
            envelope,
            password,
            envelope_tag=_KEY_ENVELOPE_TAG,
            field_lengths=(SALT_BYTES, 12, plaintext_length + 16, 1),
            aad_builder=lambda salt, extra: _aad(salt),
            profile_from_extra=True,
        )
    except WalletStoreError as current_layout_error:
        try:
            plaintext, _extra = _open_plaintext(
                envelope,
                password,
                envelope_tag=_KEY_ENVELOPE_TAG,
                field_lengths=(SALT_BYTES, 12, plaintext_length + 16),
                aad_builder=lambda salt, extra: _aad(salt),
                kdf_profile=_KDF_PROFILE_SCRYPT_V1,
            )
        except WalletStoreError:
            # Report the reason from the current-layout attempt: for a four-field envelope a bad
            # password is the likely cause, and "not the legacy layout" would be misleading.
            raise current_layout_error from None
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
        # C-10 M4: new files get the stronger profile; the byte keeps old and new distinguishable and is
        # authenticated through the AAD.
        extra_fields=(bytes((CURRENT_KDF_PROFILE,)),),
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
    key = _derive_key(password, salt, profile[0])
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


def _read_bounded_regular_file(path: str | PathLike[str], limit: int, description: str) -> bytes:
    """Read one bounded regular file, rejecting symlinks and oversized files."""
    _refuse_symlink(path)
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0)
    flags |= getattr(os, "O_NOFOLLOW", 0)
    descriptor = os.open(path, flags)
    try:
        metadata = os.fstat(descriptor)
        if not stat.S_ISREG(metadata.st_mode) or metadata.st_size > limit:
            raise WalletStoreError(
                f"{description} must be a regular file no larger than {limit} bytes"
            )
        with os.fdopen(descriptor, "rb") as source:
            descriptor = -1
            envelope = source.read(limit + 1)
    finally:
        if descriptor >= 0:
            os.close(descriptor)
    if len(envelope) > limit:
        raise WalletStoreError(f"{description} exceeds the {limit}-byte limit")
    return envelope


def _read_envelope_file(path: str | PathLike[str]) -> bytes:
    """Read one bounded regular wallet file, rejecting symlinks and oversized files."""
    return _read_bounded_regular_file(path, MAX_WALLET_FILE_BYTES, "wallet file")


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


def _wallet_envelope_profile(envelope: bytes) -> int:
    """The KDF profile a wallet-keys envelope was written with, without deriving a key.

    A three-field envelope predates the profile byte and was written under profile 1.
    """
    plaintext_length = len(_secret_frame(b"s" * 64, b"p" * 1184, b"d" * 64))
    try:
        fields = decode_frame(
            envelope, _KEY_ENVELOPE_TAG, (SALT_BYTES, 12, plaintext_length + 16, 1)
        )
    except ValueError:
        return _KDF_PROFILE_SCRYPT_V1
    return fields[3][0]


def migrate_wallet_file_v1(
    path: str | PathLike[str],
    password: bytes,
    *,
    kem_provider: CryptographyMlKem768Provider,
    nonce_registry: AeadNonceRegistry,
    entropy_source: EntropySource = SYSTEM_ENTROPY,
) -> bool:
    """Rewrite a wallet file under the current KDF profile. True when the file changed.

    Open with the profile it already names, re-seal under the current one, replace atomically. The
    file is never left half-written, and a wrong password changes nothing. Idempotent: a file
    already on the current profile is not touched.
    """
    envelope = _read_envelope_file(path)
    if _wallet_envelope_profile(envelope) == CURRENT_KDF_PROFILE:
        return False
    keys = open_wallet_keys_v1(envelope, password, kem_provider=kem_provider)
    upgraded = seal_wallet_keys_v1(
        keys,
        password,
        kem_provider=kem_provider,
        nonce_registry=nonce_registry,
        entropy_source=entropy_source,
    )
    _replace_envelope_file(path, upgraded)
    return True


def migrate_secret_file_v1(
    path: str | PathLike[str],
    password: bytes,
    *,
    nonce_registry: AeadNonceRegistry,
    entropy_source: EntropySource = SYSTEM_ENTROPY,
) -> bool:
    """Rewrite a secret file under the current KDF profile. True when the file changed."""
    envelope = _read_envelope_file(path)
    try:
        fields = decode_frame(
            envelope, SECRET_ENVELOPE_TAG, (SALT_BYTES, 12, (16, 16 + _MAX_SECRET_PLAINTEXT_BYTES), 1)
        )
    except ValueError as exc:
        raise WalletStoreError("wallet envelope is malformed or noncanonical") from exc
    if fields[3][0] == CURRENT_KDF_PROFILE:
        return False
    secret = open_secret_v1(envelope, password)
    upgraded = seal_secret_v1(
        secret,
        password,
        nonce_registry=nonce_registry,
        entropy_source=entropy_source,
    )
    _replace_envelope_file(path, upgraded)
    return True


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


# ============================================================================ OS keystore (W-4)
#
# PLAN W-4 asks for signing outside the node process, and names an OS keystore as its first,
# bounded tier. This section delivers the passphrase half of that tier: the wallet file stays
# exactly the W-3 scrypt + AES-256-GCM envelope, and **the passphrase that unlocks it** is
# protected by the operating system's per-user keystore instead of sitting in an environment
# variable or a 0600 file.
#
# On Windows the OS keystore is DPAPI: `CryptProtectData` / `CryptUnprotectData` in current-user
# scope, with an optional entropy value bound to a domain string and
# `CRYPTPROTECT_UI_FORBIDDEN` so a service never hangs on an invisible prompt. No dependency is
# needed -- `ctypes` is in the standard library -- and the binding is to the logged-in user's
# DPAPI master key, so a copied file is useless under another account.
#
# What this is NOT, stated before the code: it does not protect against code running as the
# same user. Such code can call `CryptUnprotectData` exactly as this module does. It also does
# not make the wallet file itself OS-protected (the W-3 envelope is), and it is not a hardware
# boundary. `docs/W-4-SIGNING-BOUNDARY.md` is the threat model.
#
# Other platforms: this build has no macOS Keychain / Linux Secret Service backend. Both need a
# pinned dependency (`keyring`, or `secretstorage` + a session bus) and this tree deliberately
# does not add one for a platform this task cannot test. `OsKeystoreUnavailable` says so; there
# is no fallback to a plaintext file.

#: Frame tag for a passphrase protected by the OS keystore.
OS_KEYSTORE_FRAME_TAG = "radix/wallet-os-keystore/v1"

#: Profile byte recorded in the envelope. 1 is Windows DPAPI. A future platform backend adds a
#: profile rather than changing the meaning of this one.
OS_KEYSTORE_PROFILE_DPAPI_V1 = 1
SUPPORTED_OS_KEYSTORE_PROFILES = (OS_KEYSTORE_PROFILE_DPAPI_V1,)

#: Extra entropy mixed into DPAPI. It is a constant domain separator, not a secret: DPAPI's
#: user binding is the protection. Passing it makes a blob protected by another program (or a
#: future domain) fail to open rather than silently decrypting.
OS_KEYSTORE_ENTROPY = b"radix/wallet-os-keystore/entropy/v1"

#: File bound for a protected passphrase. DPAPI adds a fixed header and a per-user master-key
#: blob; a 4096-byte passphrase stays well inside this, and a reader can enforce the bound from
#: the file's metadata before reading it.
MAX_OS_KEYSTORE_FILE_BYTES = 16 * 1024

#: `CryptProtectData` flags. UI_FORBIDDEN makes a non-interactive context (a service, the
#: signer process) fail instead of waiting for a prompt nobody can see -- the same class of
#: defect W-3 found on Windows, where `stdin.isatty()` lies for ``NUL``.
_DPAPI_UI_FORBIDDEN = 0x1
_DPAPI_DESCRIPTION = "gram wallet passphrase (PLAN W-4)"

#: (ctypes, DataBlob, CryptProtectData, CryptUnprotectData, LocalFree), resolved once.
_DPAPI_CALLS = None


class OsKeystoreError(ValueError):
    """The OS keystore refused to protect or return the wallet passphrase."""


class OsKeystoreUnavailable(OsKeystoreError):
    """This platform has no OS-keystore backend in this build."""


def os_keystore_platform() -> str:
    """The platform string, factored out so tests can exercise the unavailable path."""
    return sys.platform


def os_keystore_available() -> bool:
    """Whether this build has an OS-keystore backend on the running platform."""
    return os_keystore_platform() == "win32"


def os_keystore_description() -> str:
    """One sentence naming the backend, or what is missing and why."""
    if os_keystore_available():
        return "Windows DPAPI (current-user scope, CryptProtectData / CryptUnprotectData)"
    return (
        f"no OS-keystore backend on {os_keystore_platform()!r} in this build; macOS Keychain "
        "and Linux Secret Service need a pinned keyring/secretstorage dependency, which this "
        "tree does not carry for a platform this task cannot test"
    )


def _require_os_keystore() -> None:
    if not os_keystore_available():
        raise OsKeystoreUnavailable(
            f"the OS keystore is unavailable: {os_keystore_description()}"
        )


def _dpapi_calls():
    """Resolve the DPAPI entry points with exact prototypes (Windows only).

    The declarations are built lazily: importing this module on a POSIX host must not touch
    ``windll``, and the v1 backend has no POSIX implementation to fall back to.
    """
    global _DPAPI_CALLS
    if _DPAPI_CALLS is not None:
        return _DPAPI_CALLS
    import ctypes
    import ctypes.wintypes as wintypes

    class DataBlob(ctypes.Structure):
        _fields_ = [
            ("cbData", wintypes.DWORD),
            ("pbData", ctypes.POINTER(ctypes.c_char)),
        ]

    crypt32 = ctypes.WinDLL("crypt32", use_last_error=True)
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)

    protect = crypt32.CryptProtectData
    protect.argtypes = [
        ctypes.POINTER(DataBlob),
        wintypes.LPCWSTR,
        ctypes.POINTER(DataBlob),
        ctypes.c_void_p,
        ctypes.c_void_p,
        wintypes.DWORD,
        ctypes.POINTER(DataBlob),
    ]
    protect.restype = wintypes.BOOL

    unprotect = crypt32.CryptUnprotectData
    unprotect.argtypes = [
        ctypes.POINTER(DataBlob),
        ctypes.POINTER(wintypes.LPWSTR),
        ctypes.POINTER(DataBlob),
        ctypes.c_void_p,
        ctypes.c_void_p,
        wintypes.DWORD,
        ctypes.POINTER(DataBlob),
    ]
    unprotect.restype = wintypes.BOOL

    free = kernel32.LocalFree
    free.argtypes = [ctypes.c_void_p]
    free.restype = ctypes.c_void_p

    _DPAPI_CALLS = (ctypes, DataBlob, protect, unprotect, free)
    return _DPAPI_CALLS


def _dpapi_operation(payload: bytes, *, protect: bool) -> bytes:
    """One DPAPI call over `payload` with the domain entropy bound; never leaks its contents.

    DPAPI returns the protected bytes in an HLOCAL buffer that the caller must free; both the
    output buffer and the input copy are local to this function. The passphrase itself only ever
    exists as the caller's bytes plus a `create_string_buffer` copy, which Python cannot reliably
    zeroize -- the same honest limitation W-3 records for the W-3 envelope.
    """
    _require_os_keystore()
    ctypes, DataBlob, protect_call, unprotect_call, free = _dpapi_calls()

    def blob(data: bytes):
        # DPAPI reads cbData bytes; allocate one extra for the trailing NUL create_string_buffer
        # adds, so an empty input still has a valid pointer.
        buffer = ctypes.create_string_buffer(data, len(data) + 1)
        return DataBlob(len(data), ctypes.cast(buffer, ctypes.POINTER(ctypes.c_char))), buffer

    input_blob, keep_input = blob(payload)
    entropy_blob, keep_entropy = blob(OS_KEYSTORE_ENTROPY)
    output = DataBlob()
    if protect:
        ok = protect_call(
            ctypes.byref(input_blob),
            _DPAPI_DESCRIPTION,
            ctypes.byref(entropy_blob),
            None,
            None,
            _DPAPI_UI_FORBIDDEN,
            ctypes.byref(output),
        )
        operation = "protect"
    else:
        ok = unprotect_call(
            ctypes.byref(input_blob),
            None,
            ctypes.byref(entropy_blob),
            None,
            None,
            _DPAPI_UI_FORBIDDEN,
            ctypes.byref(output),
        )
        operation = "unprotect"
    if not ok:
        code = ctypes.get_last_error()
        try:
            detail = ctypes.FormatError(code).strip()
        except Exception:  # noqa: BLE001 - a diagnostic must never mask the refusal
            detail = "no message"
        raise OsKeystoreError(
            f"the OS keystore could not {operation} the wallet passphrase "
            f"(Windows error {code}: {detail})"
        )
    try:
        return ctypes.string_at(output.pbData, output.cbData)
    finally:
        free(output.pbData)
        del keep_input, keep_entropy


def protect_os_passphrase(password: bytes) -> bytes:
    """Protect `password` with the OS keystore and return a canonical envelope."""
    _password_bytes(password)
    protected = _dpapi_operation(password, protect=True)
    if not protected:
        raise OsKeystoreError("the OS keystore returned an empty protected passphrase")
    if len(protected) > MAX_OS_KEYSTORE_FILE_BYTES:
        raise OsKeystoreError(
            f"the OS keystore returned {len(protected)} bytes for a passphrase, over the "
            f"{MAX_OS_KEYSTORE_FILE_BYTES}-byte limit"
        )
    return frame(
        OS_KEYSTORE_FRAME_TAG,
        (bytes((OS_KEYSTORE_PROFILE_DPAPI_V1,)), protected),
    )


def unprotect_os_passphrase(envelope: bytes) -> bytes:
    """Open an OS-keystore envelope and return the wallet passphrase.

    A wrong user, a copied file from another profile, a truncated blob and a tampered blob all
    fail here: DPAPI authenticates the blob under the current user's master key. The error never
    claims which of those it was, because the API cannot distinguish them.
    """
    _require_os_keystore()
    try:
        profile_bytes, protected = decode_frame(
            envelope,
            OS_KEYSTORE_FRAME_TAG,
            (1, (1, MAX_OS_KEYSTORE_FILE_BYTES)),
        )
    except ValueError as exc:
        raise OsKeystoreError(
            "the OS-keystore file is malformed or not a gram OS-keystore envelope"
        ) from exc
    if profile_bytes[0] not in SUPPORTED_OS_KEYSTORE_PROFILES:
        raise OsKeystoreError(
            "the OS-keystore file uses an unsupported protection profile; this build cannot "
            "open it"
        )
    password = _dpapi_operation(protected, protect=False)
    try:
        _password_bytes(password)
    except ValueError:
        raise OsKeystoreError(
            "the OS keystore returned a passphrase this build will not use (empty or over the "
            "length limit)"
        ) from None
    return password


def _replace_envelope_file(path: str | PathLike[str], envelope: bytes) -> None:
    """Write `envelope` to `path` atomically, 0600, replacing any previous file.

    Unlike the never-overwrite wallet-file writer this is a rotation: the operator is explicitly
    storing a passphrase copy, and a crash between two writes must leave either the old readable
    file or the new one, never a truncated file.
    """
    _refuse_symlink(path)
    final = Path(os.fspath(path))
    temporary = final.parent / f".{final.name}-tmp-{secrets.token_hex(8)}"
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0)
    descriptor = os.open(temporary, flags, 0o600)
    try:
        with os.fdopen(descriptor, "wb") as output:
            descriptor = -1
            output.write(envelope)
            output.flush()
            os.fsync(output.fileno())
        os.replace(temporary, final)
        _sync_parent(final)
    except Exception:
        if descriptor >= 0:
            os.close(descriptor)
        try:
            temporary.unlink()
        except OSError:
            pass
        raise


def save_passphrase_os_keystore(path: str | PathLike[str], password: bytes) -> None:
    """Protect `password` with the OS keystore and atomically write it to `path`."""
    _replace_envelope_file(path, protect_os_passphrase(password))


def load_passphrase_os_keystore(path: str | PathLike[str]) -> bytes:
    """Read an OS-keystore file and return the passphrase, or raise `OsKeystoreError`."""
    try:
        envelope = _read_bounded_regular_file(
            path, MAX_OS_KEYSTORE_FILE_BYTES, "OS-keystore file"
        )
    except FileNotFoundError:
        raise OsKeystoreError(f"no OS-keystore passphrase at {path}") from None
    except (OSError, WalletStoreError) as error:
        raise OsKeystoreError(f"the OS-keystore file at {path} could not be read ({error})") from None
    return unprotect_os_passphrase(envelope)


def remove_passphrase_os_keystore(path: str | PathLike[str]) -> bool:
    """Delete the protected passphrase copy. Returns False when no file was there."""
    _refuse_symlink(path)
    try:
        os.unlink(path)
    except FileNotFoundError:
        return False
    except OSError as error:
        raise OsKeystoreError(
            f"the OS-keystore file at {path} could not be removed ({error})"
        ) from None
    _sync_parent(path)
    return True
