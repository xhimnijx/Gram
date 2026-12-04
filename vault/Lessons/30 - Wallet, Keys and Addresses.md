---
title: Wallet, Keys and Addresses
tags: [lesson, module-5]
---

# 30 - Wallet, Keys and Addresses

## What you will be able to do

- Explain the shipped wallet's four accounts, how they derive from one recovery phrase, and what an account owns.
- Describe the meta-address construction: spend key, tag image, ML-KEM-768 view key and per-note hint.
- Read the encrypted keystore: which scrypt profiles exist, which is current, and what the envelope authenticates.
- Explain why signing can happen in a separate loopback process, and why an unreachable signer fails closed.
- Compute the `gram1…`, `gramm1…` and `gramw1…` lengths, and say what the 72-bit checksum does and does not prove.
- State the honest limits: unsigned apps, Android holding no keys, gap-limit recovery, trusted signer.

## Before you start

Read [[27 - Notes, Transactions and Spends]] (a note is a key, a value and a hint) and [[29 - The Node, Miner and Transport]] (the node is the signer). The reference notes [[The Wallet and Its Accounts]], [[One-Time Addressing]] and [[Linkable Tags]] give the design history. The old note's "one-time addressing is unsolved" warning describes the state before C-8: the shipped construction solves the obstruction by making the shift **short**, below.

## Why this matters

The cryptography in Lessons 16–26 is about proofs. This lesson is about **keys**: where the secret lives, how a payment reaches someone without revealing who they are, and what an address actually is. Every privacy property the project claims (recipient unlinkability, sender ambiguity) and every custody property an exchange might rely on (one token is the wallet, the keystore is the wallet) is decided here — and so are the honest limits.

## The idea in one paragraph

A wallet is one recovery phrase turned into a small family of accounts. Each account publishes a **meta-address**: two public lattice keys plus an ML-KEM viewing key, and nothing secret. A payer encapsulates a shared secret to that viewing key and uses it to shift the published spend key into a fresh one-time key, sealing the shared secret into the note's hint; the recipient can derive the one-time secret but the payer cannot. The secret half of the wallet sits in an encrypted keystore unlocked by a passphrase, and signing can be delegated to a separate loopback process. Addresses are long, checksummed text, because a 2 KB lattice key does not fit in a normal address.

## One seed, four accounts

The recovery phrase is **BIP-39-encoded**: 12 or 24 English words with a checksum, so a mistyped word is rejected rather than silently opening a different wallet. The words are BIP-39, but the KDF from words to wallet seed deliberately **deviates**:

```
BIP-39 standard:  PBKDF2-HMAC-SHA512, salt "mnemonic" + passphrase, 2,048 iterations, 64 bytes
this wallet:      PBKDF2-HMAC-SHA256, salt "radix/wallet/" + derivation version, 600,000 iterations, 32 bytes
```

The salted version tag is why a parameter change can become derivation `v2` without orphaning `v1` phrases; the 600,000 iterations are a real work factor. The cost is interoperability: any BIP-39 tool recovers the words, not this wallet (`mnemonic.bip39_seed` exists for tests).

Accounts are a function of `(seed, index)`: `RS.keygen(parameters, rng(seed || index))` gives the spend key, and `ST.derive_view_secret(seed, index)` the ML-KEM viewing seed. The shipped wallet derives `ACCOUNTS = 4` eagerly, and can derive more on demand. `Wallet.discover` uses a BIP-44-style **gap limit of 4**: stop after four consecutive accounts with no notes. That is a real recovery limitation — a wallet whose first used account is at index 4 or beyond looks unused to an automatic scan — so the user must say how deep to look (`wallet --rescan --accounts N`). Automatic discovery is capped at 64 accounts and the wallet at 1,024, so a typo cannot spend hours deriving keys.

An account holds `secret` (repr-hidden so a crash report cannot print it), `public` $= A\cdot\text{secret}$ (the key in addresses and notes), `view_secret` (the FIPS 203 viewing seed; it cannot spend) and `notes` (unspent outputs it can spend).

## One-time addressing: meta-address and hint

The tag is a function of the secret, so one keypair has one tag and a key is spendable once. That is why the old wallet had four accounts and moved change between them. The shipped construction removes the limit: every accepted payment lands on a **fresh key with its own secret**, so an account can hold many independently spendable notes.

A recipient publishes a **meta-address** containing only public data: $K = A\cdot k$ (spend public key), $T_K = A'\cdot k$ (its tag image) and an ML-KEM-768 viewing **public** key. The payer:

1. encapsulates a shared secret $S$ to the viewing key (ML-KEM-768) and seals $S$ into the output's `hint`;
2. derives a **short** shift $\delta = \mathrm{XOF}(S)$ — a centred binomial of width `SHIFT_ETA = 2`, so each coefficient lies in $[-2,2]$;
3. publishes $P = K + A\cdot\delta = A\cdot(k+\delta)$ and $T = T_K + A'\cdot\delta = A'\cdot(k+\delta)$.

The recipient decapsulates $S$, derives the same $\delta$, checks the note key really is $K + A\cdot\delta$, and forms the one-time secret $p = k + \delta$. The payer cannot form $p$ because it never knows $k$.

Two properties make this work. **The shift must be short:** SMILE proves knowledge of a short secret with bound $\mu = 5$; because $k$ is short and $\delta$ is centred binomial of width 2, $p = k+\delta$ stays inside it. The earlier *uniform-shift* design made $p$ uniform, so the note was not openable by the proof at all — a correctness failure, and exactly the obstruction recorded in [[One-Time Addressing]]. **The hint must be committed:** sealed with AES-256-GCM after encapsulation, at most 2,048 bytes (shipped size 1,105 = 1,088-byte ciphertext + 1 version byte + 16-byte tag), and inside `Output.encode()`, so the signed message, `output_id` and state root cover it. A relay that stripped a hint would make a payment permanently undetectable while the proof still verified — a privacy break dressed as an availability problem.

**Toy check of the algebra.** Over the toy ring $\mathbb{Z}_{17}[X]/(X^2+1)$, with $A = (1,2)$, $k = (3,4)$, $A' = (2,1)$ and $\delta = (1,0)$: $A\cdot k = (1\cdot3-2\cdot4,\ 1\cdot4+2\cdot3) = (12,10) = K$; $A\cdot\delta = (1,2)$; so $P = (13,12) = A\cdot(4,4)$. The tag is $T_K = (2,11)$ and $A'\cdot\delta = (2,1)$, so $T = (4,12)$ — the same tag the recipient computes from $p = (4,4)$. The algebra is linear: that is why the sender can shift public keys without knowing the secret.

**Scanning.** The wallet walks every output. An unhinted legacy note costs one tuple comparison. A hinted note costs, per account, one ML-KEM decapsulation plus one AES-GCM open (~0.07 ms with the cached key); a note that authenticates then costs one ownership check (~135 ms) and one tag (~33 ms), cached per note. No proof is produced or verified by a scan. A **watch-only wallet** is a separate type holding the meta-address and viewing secret and **no** spend key: it can detect notes and report spent/unspent balances (tag images are additive and public) but every spending entry point refuses. The exported `gramw1…` watch key *is* the capability — anyone holding it sees the wallet's whole history — so it is secret, not published.

## The encrypted keystore

`wallet.keystore` is an encrypted envelope opened by a passphrase:

- **KDF:** scrypt then AES-256-GCM. **Profile 2** (current) uses `N = 2^17`, `r = 8`, `p = 1`, about 128 MiB of memory and four times profile 1's cost. **Profile 1** (`N = 2^15`) is legacy and **read-only**: opened only for a file that explicitly names it, then migrated.
- **Salt and nonce:** a fresh 16-byte salt and fresh 96-bit nonce, reserved in a **persistent registry** before the ciphertext is produced, so a repeated nonce from broken entropy is refused rather than emitted.
- **The profile byte is authenticated** as associated data, so changing it fails authentication instead of deriving a different key.
- **Failures are indistinguishable:** wrong passphrase and tampered ciphertext raise the same error, and callers must never treat that error as "the file is empty, start fresh".
- **No plaintext fallback:** migration reads and validates `wallet.mnemonic`, writes a *verified* keystore (re-opened and compared), then removes the plaintext. Passphrases over 4,096 bytes are refused.

On Windows, the passphrase can optionally be protected by the OS keystore (DPAPI) in `wallet-passphrase.dpapi` — a per-user copy of the passphrase, not a replacement for the keystore. **The keystore plus the passphrase are the wallet**: neither alone restores anything. Python cannot reliably zeroize memory, and that is recorded.

## Signing outside the node process

A SMILE proof needs the spend secret in memory while it is generated, so "the key never leaves the keystore" is not achievable in one process. The project moves the secret into a separate process with a narrow boundary: the `gram signer` service.

- It binds **127.0.0.1 only** — a numeric loopback IPv4 literal, refused otherwise — because a signing service reachable from the network is a wallet handed to anyone with the token.
- It publishes `signer.json` (mode 0600) with an endpoint, a 32-byte per-session token, a pid, a wallet fingerprint and the chain tip.
- A request carries exactly `{v, op, token, to, amount, fee, chain_tip}`; an unknown field is refused, because two spellings of one request is how a signing policy gets bypassed.
- What crosses is exactly what a peer would send: terms one way, the public wire transaction the other. The seed, spend secret, note secrets and proof masks never cross.
- **The client fails closed:** a wallet with a signer configured never signs locally when the service is unreachable.

Two honest limits. The service is **trusted, not verified**: it holds the key, so it can pay anyone, and a node cannot tell a correctly proven payment to a different address than it requested. And it holds the decrypted seed in its own memory for its lifetime — process separation moves where that is, it does not make it disappear. The node's own `/rpc/v1/send` still signs from the node's wallet, so for an exchange the bearer token remains the practical spending credential.

## Addresses and checksums

Two shipping formats share the shape `<network prefix> 1 <version digit> <payload> <checksum>`.

| Format | Starts | Payload | Length |
|---|---|---|---:|
| payment address | `gram1` | 2,048-byte public key | **2,749** |
| meta-address | `gramm1` | $K$ (2,048) + $T_K$ (512) + ML-KEM view public (1,184) = 3,744 bytes | **5,011** |
| watch key | `gramw1` | 2-byte index + $K$ + $T_K$ + view public + 64-byte view seed = 3,810 bytes | **5,099** |

The arithmetic: payment $4+1+1+\lceil 2{,}048 \times 4/3\rceil+12 = 4+1+1+2{,}731+12 = 2{,}749$; meta $5+1+1+\lceil 3{,}744 \times 4/3\rceil+12 = 5+1+1+4{,}992+12 = 5{,}011$. Network prefixes are a **closed set**: `gram` testnet, `grmd` devnet, `grms` stagenet, `grmn` mainnet. An unknown prefix names the known networks; a known but wrong prefix names both networks. Only version `1` is read.

The **checksum** is 72 bits: 9 bytes of SHA-256 over a domain-separated frame of the network prefix, version byte and payload *text*, rendered as 12 base64url characters:

$$
\mathrm{checksum} = \mathrm{SHA256}(\texttt{"radix/address/checksum/v1"} \| \texttt{0x00} \| \text{prefix} \| \texttt{0x00} \| \text{version} \| \text{payload\_text})[0{:}9].
$$

Three facts matter. It is a **hash, not a CRC**: one mutated character flips about half the checksum bits, so a random mistyped address is accepted with probability at most $2^{-72}$ — measured, not just modelled. It is **not authentication**: anyone can mint a valid address for any key; its job is to reject accidental corruption. And decoding is **canonical**: Python's base64 decoder accepts non-zero trailing padding bits, so the decoder re-encodes and compares; every typo either changes the checksummed material or is refused.

A plain `gram1…` address is linkable by design — every payment to it shares one key. A meta-address is what you publish for receive. `Account.short`, the 16-hex-character display id, is **not** an address and must never be paid.

## Honest limits

- Desktop applications and the Android app are **unsigned prototypes**; macOS and Windows will warn, and the release gate is closed on purpose.
- The Android app is a thin HTTP client that **holds no keys and does no proving**; the node signs. Anyone on the same network can spend the same faucet.
- No hardware wallet, no multisig, no offline signing. An OS-keystore passphrase and a separate signing process exist; hardware custody does not.
- The signer is loopback-only and trusted; the node's `/rpc/v1` token is the wallet in practice.
- A wallet whose first used account is beyond the gap limit is not found automatically (W-6).
- The viewing capability reveals a wallet's whole history to whoever holds it — the accepted Monero-style leakage, not a break.

## Worked example

**(a) Address lengths.** A payload of 2,048 bytes encodes to $\lceil 2{,}048 \times 4/3\rceil = 2{,}731$ base64url characters; 3,744 bytes to exactly 4,992; 3,810 bytes to 5,080. Add prefix (`gram` = 4; `gramm`/`gramw` = 5), separator `1`, version `1` and 12 checksum characters: 2,749, 5,011, 5,099. The meta-address is 2,262 characters longer because it carries a 512-byte tag image and a 1,184-byte viewing key.

**(b) Checksum cost.** A single mistyped character in a 5,011-character meta-address has a different checksum except with probability about $2^{-72}$, so a verifying wallet rejects it before sending. Truncating it to the payment format's 2,749 characters is caught by the length check first, with an error that says the address may be truncated or predate the versioned format.

**(c) Keystore work factor.** Profile 2's scrypt memory cost is $128 \times N \times r$ bytes $= 128 \times 131{,}072 \times 8 = 134{,}217{,}728$ bytes, about 128 MiB per guess, at roughly four times profile 1's cost. The memory hardness is the point: a GPU attacker's parallelism is limited by memory, not arithmetic.

## Exercises

1. Compute the payload length and full address length for the plain and meta formats, showing the ceiling arithmetic.
2. Why does a second payment to the same *plain* address arrive at a key the account must not reuse for spending? What changes with a meta-address?
3. What is the KDF profile byte authenticated for, and why would silently re-deriving under new parameters be worse than refusing?
4. A signer is configured but its process is down. What does the wallet do, and what is the danger of the alternative?
5. In the toy ring, let $k = (1,2)$, $\delta = (0,1)$, $A = (2,1)$ over $\mathbb{Z}_{17}[X]/(X^2+1)$. Compute $K$, $A\cdot\delta$ and $P$, and verify $P = A\cdot(k+\delta)$.
6. Run `python -m pytest -q -o addopts="" tests/test_testnet_address.py tests/test_testnet_wallet_keystore.py tests/test_wallet_signer.py tests/test_testnet_stealth.py` from `C:\Radix`. Report the result and one rule the address tests pin about canonical encoding.

## Answers

1. Plain: $\lceil 2{,}048 \times 4/3\rceil = 2{,}731$ payload characters, address $4+1+1+2{,}731+12 = 2{,}749$. Meta: payload $2{,}048+512+1{,}184 = 3{,}744$ bytes $\to$ 4,992 characters, address $5+1+1+4{,}992+12 = 5{,}011$.
2. The tag is a function of the key, and a plain address is one key, so that key can be spent once; a second payment to it lands on a key whose tag is already spent. With a meta-address, each payment derives a fresh key from a fresh KEM secret, so each note has its own tag and the account holds many spendable notes.
3. It is inside the authenticated envelope (AAD), so changing it fails authentication instead of deriving a different key. Silent re-derivation under new parameters could "succeed" with a key the writer never used — a silent wallet corruption — whereas a new profile keeps old files readable and new files distinguishable.
4. It fails closed: an error, and no local signing. The alternative would quietly sign with a local copy of the secret, which is exactly the extra signing surface the boundary exists to remove, and the user would believe the signer was in use.
5. $A\cdot k = (2\cdot1-1\cdot2,\ 2\cdot2+1\cdot1) = (0,5) = K$. $A\cdot\delta = (2\cdot0-1\cdot1,\ 2\cdot1+1\cdot0) = (-1,2) = (16,2)$. $P = (16,7)$. Check: $k+\delta = (1,3)$ and $A\cdot(1,3) = (2-3,\ 6+1) = (-1,7) = (16,7)$.
6. The suites should pass. Canonical encoding: a base64url string that decodes to the right bytes but is not the unique spelling of them — for example changed padding bits in the final character — is refused rather than re-encoded, so one key cannot have two accepted spellings.

## Where this lives in the code

- `radix_testnet/wallet.py` — `ACCOUNTS`, `GAP_LIMIT`, `_derive_account`, `Account`, `Wallet.scan`, `discover`, `build_spend`, `export_watch_only`, `SignerService`, `SignerClient`, `SignerDescriptor`, `save_wallet_keystore`, `read_wallet_keystore`.
- `radix_testnet/address.py` — `address_of`, `parse_address`, `checksum_bytes`, `address_length`, `NETWORK_PREFIXES`.
- `radix_testnet/stealth.py` — `MetaAddress`, `WatchKey`, `make_payment`, `claim`, `HINT_BYTES` (1,105), `META_PREFIXES` (`gramm`), `WATCH_PREFIXES` (`gramw`).
- `radix_core/candidate_b/lattice/stealth.py` — `short_shift` (centred binomial, `SHIFT_ETA = 2`), `public_of`, `tag_of`, `recipient_derive`.
- `radix_core/wallet_keystore.py` — scrypt profiles, AES-256-GCM envelopes, `SCRYPT_V2_N = 2^17`, `CURRENT_KDF_PROFILE`, `open_secret_v1`, `migrate_wallet_file_v1`, OS-keystore DPAPI helpers.
- `radix_testnet/mnemonic.py` — BIP-39 encoding, `wallet_seed` (PBKDF2-HMAC-SHA256, 600,000 iterations), `DERIVATION_VERSION`.
- Docs: `docs/W-4-OS-KEYSTORE-AND-SIGNER.md`, `docs/W-5-VIEW-KEYS.md`, `docs/C-10-CONSTANT-TIME.md` §2.
- Tests: `tests/test_testnet_address.py`, `tests/test_testnet_wallet_keystore.py`, `tests/test_testnet_stealth.py`, `tests/test_testnet_watch_only.py`, `tests/test_wallet_signer.py`, `tests/test_testnet_wallet_recovery.py`.

## Checkpoint

1. What are the three public values in a meta-address, and which lets the payer derive a one-time key?
2. Why must the shift be short, and what goes wrong with a uniform one?
3. Which scrypt profile is current, which is legacy, and what is the profile byte for?
4. What does the signer boundary protect, and what does it not protect?
5. Why is a `gramm1…` address much longer than a `gram1…` one, and what do you get for the extra length?
