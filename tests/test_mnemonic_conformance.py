"""BIP-39 conformance, and the deliberate way this wallet departs from it.

The vectors are the official ones from the `trezor/python-mnemonic` repository (the set the BIP-39
text refers to), English wordlist, passphrase `"TREZOR"`. They are embedded rather than downloaded
so the test runs offline and cannot silently pass against a changed upstream.

Two different claims are being made, and conflating them would be the easy mistake:

1. **The mnemonic encoding is BIP-39.** entropy <-> words, and the checksum, match the official
   vectors exactly. This is what `to_mnemonic` / `to_entropy` do.
2. **The wallet's key derivation is NOT BIP-39.** `wallet_seed` uses PBKDF2-HMAC-SHA256 with a
   version-tagged salt and 600,000 iterations, not BIP-39's PBKDF2-HMAC-SHA512 with the
   `"mnemonic"+passphrase` salt and 2,048 iterations. `bip39_seed` implements the standard so the
   vectors can be checked and so a user can recover the phrase elsewhere; `wallet_seed` must never
   silently become it, because that would invalidate every existing wallet.

The last section pins the parts of `wallet_seed` that must not drift: the version is in the salt,
and the work factor is 600,000.
"""

import time

import pytest

from radix_testnet import mnemonic as M

#: (entropy hex, BIP-39 mnemonic, BIP-39 seed hex with passphrase "TREZOR").
VECTORS = [
    (
        "00000000000000000000000000000000",
        "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
        "c55257c360c07c72029aebc1b53c05ed0362ada38ead3e3e9efa3708e53495531f09a6987599d18264c1e1c92f2cf141630c7a3c4ab7c81b2f001698e7463b04",
    ),
    (
        "7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f",
        "legal winner thank year wave sausage worth useful legal winner thank yellow",
        "2e8905819b8723fe2c1d161860e5ee1830318dbf49a83bd451cfb8440c28bd6fa457fe1296106559a3c80937a1c1069be3a3a5bd381ee6260e8d9739fce1f607",
    ),
    (
        "80808080808080808080808080808080",
        "letter advice cage absurd amount doctor acoustic avoid letter advice cage above",
        "d71de856f81a8acc65e6fc851a38d4d7ec216fd0796d0a6827a3ad6ed5511a30fa280f12eb2e47ed2ac03b5c462a0358d18d69fe4f985ec81778c1b370b652a8",
    ),
    (
        "ffffffffffffffffffffffffffffffff",
        "zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo wrong",
        "ac27495480225222079d7be181583751e86f571027b0497b5b5d11218e0a8a13332572917f0f8e5a589620c6f15b11c61dee327651a14c34e18231052e48c069",
    ),
    (
        "000000000000000000000000000000000000000000000000",
        "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon agent",
        "035895f2f481b1b0f01fcf8c289c794660b289981a78f8106447707fdd9666ca06da5a9a565181599b79f53b844d8a71dd9f439c52a3d7b3e8a79c906ac845fa",
    ),
    (
        "0000000000000000000000000000000000000000000000000000000000000000",
        "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon art",
        "bda85446c68413707090a52022edd26a1c9462295029f2e60cd7c4f2bbd3097170af7a4d73245cafa9c3cca8d561a7c3de6f5d4a10be8ed2a5e608d68f92fcc8",
    ),
    (
        "f30f8c1da665478f49b001d94c5fc452",
        "vessel ladder alter error federal sibling chat ability sun glass valve picture",
        "2aaa9242daafcee6aa9d7269f17d4efe271e1b9a529178d7dc139cd18747090bf9d60295d0ce74309a78852a9caadf0af48aae1c6253839624076224374bc63f",
    ),
    (
        "c10ec20dc3cd9f652c7fac2f1230f7a3c828389a14392f05",
        "scissors invite lock maple supreme raw rapid void congress muscle digital elegant little brisk hair mango congress clump",
        "7b4a10be9d98e6cba265566db7f136718e1398c71cb581e1b2f464cac1ceedf4f3e274dc270003c670ad8d02c4558b2f8e39edea2775c9e232c7cb798b069e88",
    ),
    (
        "f585c11aec520db57dd353c69554b21a89b20fb0650966fa0a9d6f74fd989d8f",
        "void come effort suffer camp survey warrior heavy shoot primary clutch crush open amazing screen patrol group space point ten exist slush involve unfold",
        "01f5bced59dec48e362f2c45b5de68b9fd6c92c6634f44d6d40aab69056506f0e35524a518034ddc1192e1dacd32c1ed3eaa3c3b131c88ed8e7e54c49a5d0998",
    ),
]

PASSPHRASE = "TREZOR"


def ids():
    return [f"{len(entropy)//2}B-{entropy[:8]}" for entropy, _phrase, _seed in VECTORS]


# ------------------------------------------------------- encoding conformance


@pytest.mark.parametrize("entropy_hex, phrase, _seed", VECTORS, ids=ids())
def test_entropy_to_mnemonic_matches_the_official_vector(entropy_hex, phrase, _seed):
    assert M.to_mnemonic(bytes.fromhex(entropy_hex)) == phrase


@pytest.mark.parametrize("entropy_hex, phrase, _seed", VECTORS, ids=ids())
def test_mnemonic_to_entropy_matches_the_official_vector(entropy_hex, phrase, _seed):
    assert M.to_entropy(phrase).hex() == entropy_hex


@pytest.mark.parametrize("entropy_hex, phrase, _seed", VECTORS, ids=ids())
def test_the_round_trip_is_exact(entropy_hex, phrase, _seed):
    """Words -> entropy -> words must return the identical phrase, not merely a valid one."""
    entropy = M.to_entropy(phrase)
    assert M.to_mnemonic(entropy) == phrase


@pytest.mark.parametrize("entropy_hex, phrase, _seed", VECTORS, ids=ids())
def test_the_passphrase_is_part_of_the_bip39_seed(entropy_hex, phrase, _seed):
    """Positive and negative together: the vector matches WITH the passphrase, and not without.

    A test that only checked the passphrase case would pass on an implementation that ignored it
    in a way that happened to collide -- this pairs the two so that cannot happen.
    """
    assert M.bip39_seed(phrase, PASSPHRASE).hex() == _seed
    assert M.bip39_seed(phrase, "").hex() != _seed


# ---------------------------------------------------------- checksum rejection


def test_a_valid_phrase_is_accepted():
    """The positive case first: rejection tests mean nothing if the good path is broken."""
    phrase = VECTORS[0][1]
    assert M.to_entropy(phrase) == bytes(16)


def test_a_wrong_last_word_is_refused():
    """The final word carries the checksum, so most single-word substitutions fail it."""
    phrase = VECTORS[0][1]
    words = phrase.split()
    broken = " ".join(words[:-1] + ["zoo"])
    with pytest.raises(M.MnemonicError):
        M.to_entropy(broken)


def test_a_single_word_substitution_can_break_the_checksum():
    """Words that are each valid but together carry a wrong checksum.

    A substitution is NOT guaranteed to fail: the final word holds the checksum, so a random
    replacement passes about one time in sixteen. The first version of this test assumed otherwise
    and happened to pick a passing substitution, which is why the search below looks for a
    failure rather than constructing one by hand -- and why it asserts that both outcomes exist.
    """
    words = VECTORS[0][1].split()
    head = words[:-1]

    accepted, rejected = [], []
    for candidate in M.ENGLISH[:64]:
        attempt = " ".join(head + [candidate])
        try:
            M.to_entropy(attempt)
        except M.MnemonicError:
            rejected.append(candidate)
        else:
            accepted.append(candidate)

    assert rejected, "no single-word substitution broke the checksum; the check may be absent"
    assert accepted, "no substitution was accepted, so the positive case is missing"

    with pytest.raises(M.MnemonicError, match="checksum"):
        M.to_entropy(" ".join(head + [rejected[0]]))


def test_a_word_that_is_not_in_the_list_is_refused():
    with pytest.raises(M.MnemonicError, match="not in the word list"):
        M.to_entropy("notaword " + " ".join(VECTORS[0][1].split()[1:]))


def test_a_wrong_word_count_is_refused():
    with pytest.raises(M.MnemonicError, match="12, 15, 18, 21 or 24"):
        M.to_entropy("abandon abandon abandon")


def test_case_and_spacing_are_normalised_but_content_is_not():
    """The positive: the same phrase in different case is the same wallet."""
    phrase = VECTORS[0][1]
    assert M.to_entropy("  " + phrase.upper() + "  ") == M.to_entropy(phrase)
    # The negative: normalisation must not paper over a wrong word.
    with pytest.raises(M.MnemonicError):
        M.to_entropy(phrase.replace("about", "abandon"))


# --------------------------------------------------------------- the word list


def test_the_word_list_is_the_official_english_one():
    """2048 words, and the anchors that would catch a list off by one or reversed."""
    assert len(M.ENGLISH) == 2048, "the BIP-39 English list has exactly 2048 words"
    assert len(set(M.ENGLISH)) == 2048, "the list has duplicates"
    assert M.ENGLISH[0] == "abandon"
    assert M.ENGLISH[1] == "ability"
    assert M.ENGLISH[-1] == "zoo"
    assert M.ENGLISH[-2] == "zone"
    # Sorted, which is how the published list is ordered and how the index works.
    assert list(M.ENGLISH) == sorted(M.ENGLISH)


def test_entropy_sizes_match_the_word_counts():
    for words, bits in ((12, 128), (15, 160), (18, 192), (21, 224), (24, 256)):
        assert M.entropy_for_word_count(words) == bits
        assert len(M.to_mnemonic(bytes(bits // 8)).split()) == words


# ------------------------------------------------- the wallet derivation itself


def test_the_derivation_version_is_in_the_salt():
    """Clause 2: prove the version is part of the derivation, not decoration.

    If it were not, two versions would produce the same seed and a parameter change could never
    be introduced without orphaning every phrase.
    """
    phrase = VECTORS[0][1]
    v1 = M.wallet_seed(phrase, "v1")
    v2 = M.wallet_seed(phrase, "v2")
    assert v1 != v2, "the derivation version does not affect the seed"
    assert M.wallet_seed(phrase, M.DERIVATION_VERSION) == v1
    assert M.DERIVATION_VERSION == "v1"


def test_the_seed_is_byte_identical_to_the_pre_change_derivation():
    """The constraint that mattered most: this work must not move any existing wallet's seed.

    Recomputes the derivation exactly as it stood before (a literal `"v1"` in the salt) and
    requires the current `wallet_seed` to match it byte for byte. Introducing `DERIVATION_VERSION`
    and `bip39_seed` must be invisible here -- if this test ever fails, every existing wallet has
    been orphaned.
    """
    import hashlib

    phrase = VECTORS[0][1]
    literal = hashlib.pbkdf2_hmac(
        "sha256",
        M.normalise(phrase).encode("utf-8"),
        b"radix/wallet/v1",
        600_000,
        dklen=32,
    )
    assert M.wallet_seed(phrase) == literal
    assert M.wallet_seed(phrase) == M.wallet_seed(phrase, "v1")


def test_the_work_factor_is_pinned():
    """The iteration count is a security parameter; a silent change would silently weaken it."""
    assert M.SEED_ITERATIONS == 600_000
    phrase = VECTORS[0][1]
    fast = __import__("hashlib").pbkdf2_hmac(
        "sha256", M.normalise(phrase).encode(), b"radix/wallet/v1", 1_000, dklen=32
    )
    assert M.wallet_seed(phrase) != fast


def test_the_wallet_derivation_is_not_the_bip39_one():
    """The deviation, asserted rather than left implicit.

    These two must not converge by accident: `wallet_seed` is what every existing wallet was built
    from, and `bip39_seed` is interoperability only.
    """
    phrase = VECTORS[0][1]
    assert M.wallet_seed(phrase) != M.bip39_seed(phrase, "")
    assert len(M.wallet_seed(phrase)) == 32
    assert len(M.bip39_seed(phrase, "")) == 64


def test_the_wallet_seed_is_deterministic_and_phrase_specific():
    """Positive: the same phrase always gives the same seed. Negative: a different phrase does not."""
    first = VECTORS[0][1]
    second = VECTORS[1][1]
    assert M.wallet_seed(first) == M.wallet_seed(first)
    assert M.wallet_seed(first) != M.wallet_seed(second)


def test_the_derivation_cost_is_in_the_expected_range():
    """Measured on this machine and asserted loosely, so a regression is visible.

    The point is not the exact time -- that moves with hardware -- but that the work factor is
    actually being paid. A seed derived in a millisecond would mean the KDF is not running.
    """
    phrase = VECTORS[0][1]
    start = time.perf_counter()
    M.wallet_seed(phrase)
    elapsed = time.perf_counter() - start
    assert 0.02 < elapsed < 5.0, f"the KDF took {elapsed * 1000:.0f} ms, which is not 600k PBKDF2"
