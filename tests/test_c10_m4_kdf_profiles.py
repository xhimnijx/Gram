"""C-10 M4: the keystore KDF profile change, its compatibility, and its migration.

The finding was that scrypt at N = 2^15 is about four times below current guidance. The fix is a new profile carried in
the envelope, with old files still readable and a migration that rewrites them. These tests pin all three: the new
files use the stronger profile, the old files still open, and a migration actually moves a file and is idempotent.
"""

from __future__ import annotations

import time

import pytest
from radix_core import wallet_keystore as K
from radix_core.cryptography_backend import CryptographyMlKem768Provider
from radix_core.providers import AeadNonceRegistry
from radix_core.wallet import generate_wallet_keys_v1
from radix_core.wallet_keystore import (
    WalletStoreError,
    load_secret_file_v1,
    load_wallet_file_v1,
    migrate_secret_file_v1,
    migrate_wallet_file_v1,
    open_secret_v1,
    open_wallet_keys_v1,
    save_secret_file_v1,
    save_wallet_file_v1,
    seal_wallet_keys_v1,
)

PASSWORD = b"a sufficiently long test passphrase"


def registry(tmp_path, name: str) -> AeadNonceRegistry:
    return AeadNonceRegistry(
        max_entries=None, database_path=tmp_path / f"{name}-nonces.sqlite3"
    )


def test_the_current_profile_is_the_stronger_one():
    assert K.CURRENT_KDF_PROFILE == 2
    assert K._SCRYPT_N_BY_PROFILE[2] == 1 << 17, "the new profile must be four times the memory"
    assert K._SCRYPT_N_BY_PROFILE[1] == 1 << 15
    assert set(K.SUPPORTED_KDF_PROFILES) == {1, 2}


def test_the_stronger_profile_costs_more_than_the_old_one():
    """A parameter change that does not cost more is not a parameter change."""
    salt = b"0" * K.SALT_BYTES
    started = time.perf_counter()
    K._derive_key(PASSWORD, salt, K._KDF_PROFILE_SCRYPT_V1)
    old = time.perf_counter() - started
    started = time.perf_counter()
    K._derive_key(PASSWORD, salt, K.CURRENT_KDF_PROFILE)
    new = time.perf_counter() - started
    assert new > old * 2, f"profile 2 took {new:.3f}s against {old:.3f}s for profile 1"


def test_new_secret_files_are_written_under_the_current_profile(tmp_path):
    registry_a = registry(tmp_path, "a")
    path = tmp_path / "phrase.bin"
    save_secret_file_v1(path, b"twenty-four words", PASSWORD, nonce_registry=registry_a)

    fields = K.decode_frame(
        path.read_bytes(),
        K.SECRET_ENVELOPE_TAG,
        (K.SALT_BYTES, 12, (16, 16 + K._MAX_SECRET_PLAINTEXT_BYTES), 1),
    )
    assert fields[3][0] == K.CURRENT_KDF_PROFILE
    assert load_secret_file_v1(path, PASSWORD) == b"twenty-four words"


def test_a_legacy_secret_envelope_still_opens_and_migrates(tmp_path):
    """A file written before the change must open, and the migration must move it."""
    registry_a = registry(tmp_path, "b")
    legacy = K._seal_plaintext(
        K._secret_payload(b"an old phrase"),
        PASSWORD,
        envelope_tag=K.SECRET_ENVELOPE_TAG,
        aad_builder=lambda salt, extra: K._secret_aad(salt, extra[0]),
        extra_fields=(bytes((K._KDF_PROFILE_SCRYPT_V1,)),),
        nonce_registry=registry_a,
        kdf_profile=K._KDF_PROFILE_SCRYPT_V1,
    )
    path = tmp_path / "legacy.bin"
    K._write_envelope_file(path, legacy)

    assert open_secret_v1(legacy, PASSWORD) == b"an old phrase"

    registry_b = registry(tmp_path, "b2")
    assert migrate_secret_file_v1(path, PASSWORD, nonce_registry=registry_b) is True
    fields = K.decode_frame(
        path.read_bytes(),
        K.SECRET_ENVELOPE_TAG,
        (K.SALT_BYTES, 12, (16, 16 + K._MAX_SECRET_PLAINTEXT_BYTES), 1),
    )
    assert fields[3][0] == K.CURRENT_KDF_PROFILE
    assert load_secret_file_v1(path, PASSWORD) == b"an old phrase"
    # Idempotent: a second migration has nothing to do.
    assert migrate_secret_file_v1(path, PASSWORD, nonce_registry=registry_b) is False


def test_a_legacy_wallet_file_still_opens_and_migrates(tmp_path):
    provider = CryptographyMlKem768Provider()
    keys = generate_wallet_keys_v1(provider)
    registry_a = registry(tmp_path, "c")
    plaintext = K._secret_frame(
        keys.spend_secret, keys.viewing_public_key, keys.decapsulation_key
    )
    legacy = K._seal_plaintext(
        plaintext,
        PASSWORD,
        envelope_tag=K._KEY_ENVELOPE_TAG,
        aad_builder=lambda salt, extra: K._aad(salt),
        # Three fields: no profile byte. This is exactly the pre-M4 layout.
        extra_fields=(),
        nonce_registry=registry_a,
        kdf_profile=K._KDF_PROFILE_SCRYPT_V1,
    )
    path = tmp_path / "legacy-wallet.bin"
    K._write_envelope_file(path, legacy)

    assert load_wallet_file_v1(path, PASSWORD, kem_provider=provider) == keys
    assert K._wallet_envelope_profile(legacy) == K._KDF_PROFILE_SCRYPT_V1

    registry_b = registry(tmp_path, "c2")
    assert (
        migrate_wallet_file_v1(
            path, PASSWORD, kem_provider=provider, nonce_registry=registry_b
        )
        is True
    )
    assert K._wallet_envelope_profile(path.read_bytes()) == K.CURRENT_KDF_PROFILE
    assert load_wallet_file_v1(path, PASSWORD, kem_provider=provider) == keys
    assert (
        migrate_wallet_file_v1(
            path, PASSWORD, kem_provider=provider, nonce_registry=registry_b
        )
        is False
    )


def test_a_new_wallet_envelope_records_the_profile(tmp_path):
    provider = CryptographyMlKem768Provider()
    keys = generate_wallet_keys_v1(provider)
    envelope = seal_wallet_keys_v1(
        keys, PASSWORD, kem_provider=provider, nonce_registry=registry(tmp_path, "d")
    )
    assert K._wallet_envelope_profile(envelope) == K.CURRENT_KDF_PROFILE
    assert open_wallet_keys_v1(envelope, PASSWORD, kem_provider=provider) == keys


def test_an_unsupported_profile_is_refused_before_derivation(tmp_path):
    legacy = K._seal_plaintext(
        K._secret_payload(b"x"),
        PASSWORD,
        envelope_tag=K.SECRET_ENVELOPE_TAG,
        aad_builder=lambda salt, extra: K._secret_aad(salt, extra[0]),
        extra_fields=(bytes((99,)),),
        nonce_registry=registry(tmp_path, "e"),
        kdf_profile=K._KDF_PROFILE_SCRYPT_V1,
    )
    with pytest.raises(WalletStoreError, match="unsupported key-derivation profile"):
        open_secret_v1(legacy, PASSWORD)


def test_a_migration_with_the_wrong_password_changes_nothing(tmp_path):
    """A migration that cannot authenticate must leave the file byte-identical."""
    provider = CryptographyMlKem768Provider()
    keys = generate_wallet_keys_v1(provider)
    plaintext = K._secret_frame(
        keys.spend_secret, keys.viewing_public_key, keys.decapsulation_key
    )
    legacy = K._seal_plaintext(
        plaintext,
        PASSWORD,
        envelope_tag=K._KEY_ENVELOPE_TAG,
        aad_builder=lambda salt, extra: K._aad(salt),
        extra_fields=(),
        nonce_registry=registry(tmp_path, "g"),
        kdf_profile=K._KDF_PROFILE_SCRYPT_V1,
    )
    path = tmp_path / "legacy-wallet.bin"
    K._write_envelope_file(path, legacy)
    before = path.read_bytes()

    with pytest.raises(WalletStoreError):
        migrate_wallet_file_v1(
            path,
            b"the wrong passphrase",
            kem_provider=provider,
            nonce_registry=registry(tmp_path, "g2"),
        )
    assert path.read_bytes() == before, "a failed migration must not touch the file"
