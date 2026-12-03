# W-4: the OS keystore, and signing outside the node process

**Status:** implemented and measured. **Date:** 2026-12-02.
**Code:** `radix_core/wallet_keystore.py` (DPAPI backend, OS-keystore envelope),
`radix_testnet/wallet.py` (`SignerService`, `SignerClient`, `SignerDescriptor`, the
`Wallet.signer` seam, the `<data-dir>/wallet-passphrase.dpapi` wrappers),
`radix_testnet/cli.py` (`wallet --keychain-*`, `--wallet-passphrase-keychain`, `signer`, `sign`,
`node --signer`).
**Tests:** `tests/test_wallet_os_keystore.py` (17), `tests/test_wallet_signer.py` (22; two
marked `slow` and run a real proof through two process boundaries).

PLAN W-4 says: *"Hardware wallet or OS-keystore integration. **Done when:** signing happens
outside the node process on at least one platform."*

This document answers that in three parts: **which tier was delivered** (tiers 1 and 2), **why
tier 3 was not reached**, and **exactly what the delivered boundary does and does not protect**.
If only one paragraph is read, it should be §1.3.

---

## 1. The verdict in one page

### 1.1 Tier 1 — the OS keystore holds the passphrase: **delivered on Windows**

The wallet file is still the W-3 envelope (scrypt; profile 1 at N=2¹⁵, profile 2 at N=2¹⁷ since C-10 M4 → AES-256-GCM). What changed is where
the **passphrase that opens it** can live. Instead of an environment variable or a 0600 file it
can be protected by **Windows DPAPI** — current-user scope, `CryptProtectData` /
`CryptUnprotectData`, a domain-separated entropy value and `CRYPTPROTECT_UI_FORBIDDEN` — and
stored beside the keystore as `wallet-passphrase.dpapi`.

- No new dependency. The calls are declared with `ctypes`, which is in the standard library.
- `wallet --keychain-store` **verifies the passphrase opens the wallet first**, then stores it;
  a typo is refused with "nothing was stored" rather than becoming a DPAPI error later.
- `--wallet-passphrase-keychain` on `node`, `wallet` and `signer` reads it; if it is missing or
  fails to unprotect, that is a **refusal**, never a fall back to the environment or a prompt.
- `/api/status` reports `wallet.passphrase_source: "passphrase_os_keystore"`; the W-3
  `unattended` flag stays `false` because this is not a W-3 unattended source.
- macOS Keychain and Linux Secret Service are **not** in this build. They need a pinned
  `keyring`/`secretstorage` dependency, and this task could not test either platform; the
  backend raises `OsKeystoreUnavailable` and says so. There is no plaintext fallback.

Measured on this machine: DPAPI protect **0.27 ms**, unprotect **0.23 ms** per call (mean of the
best 20-call run of 5). The keystore scrypt cost rose with C-10 M4 (profile 2: ~0.3 s; profile-1 files are unchanged).

### 1.2 Tier 2 — a separate signing process: **delivered**

A SMILE ring signature needs the spend secret **in memory while the proof is generated**; there
is no ECDSA-style trick where a device signs a hash. So the only honest way to move signing out
is to move the process that holds the secret. `radix_testnet/wallet.py` now contains:

- **`signer`** — a process that unlocks the wallet **once** and holds it. It listens on a
  loopback IP literal, publishes `signer.json` (endpoint + 32-byte per-run token, 0600), and
  serves `sign_spend` / `status` requests. It reloads the persisted chain on every request so it
  cannot sign against an anchor the node has already left.
- **`sign`** — a client that sends `(recipient, amount, fee, chain tip)` and receives the
  **public `spend_to_wire` payload**, then submits it to a node's `/api/tx`. This process never
  unlocks the wallet and holds no spend key.
- **`Wallet.signer`** — a per-wallet, per-process seam: when set, `build_spend` delegates and
  **never falls back** to the local secret. Unknown/corrupt payloads, a wrong fee and a wrong
  tip are refusals. `build_replacement`/`cancel_spend` refuse in v1 rather than sign locally.
- **`node --signer`** — the node's `/api/send`/`/rpc/v1/send` delegate the proof to the service;
  the node refuses to start in that mode if the service's wallet fingerprint differs from the
  node's, because `/api/send` would then spend a different wallet.

The evidence for the done-when is a **real proof through real process boundaries**:
`tests/test_wallet_signer.py::test_a_spend_signed_in_another_process_is_accepted_by_a_node`.

1. A **third process** (a setup subprocess) generates the funded wallet and writes its keystore;
   the node process never learns its phrase.
2. The **signer subprocess** is started with `--wallet-passphrase-keychain`; its environment has
   **no** `RADIX_WALLET_PASSPHRASE`/`RADIX_TESTNET_UNATTENDED` and there is no passphrase file.
3. The node process holds a **different wallet with no notes**.
4. Every local prover entry point in the node process is **poisoned** (`RS.sign_tagged`,
   `tagged._sign`, `tagged.build_tagged_spend`, `rust_backend.prove_tagged` all raise if called).
5. `node.send(...)` still succeeds; the chain accepts the real tagged ring proof; the block is
   mined; the recipient scans 100 atoms.
6. The reply carries the signer's pid, which is **not** the node's pid, and the signer's wallet
   fingerprint is the one the setup process created.

The companion test `test_the_sign_cli_command_gets_a_real_signature_and_a_node_accepts_it` drives
the operator-facing path (`sign` → `signer` → node `/api/tx`) with the same poisoning.

### 1.3 The limit that must not be smoothed over

There are two shapes of the delivered tier 2, and they are **not equally strong**:

| shape | who holds the spend secret | signing outside the node process | secret never in the node process |
|---|---|---|---|
| `sign` CLI + signer, node process given the chain and a **different** wallet | the signer process only | **yes** | **for that spend: yes** — the funded wallet's keystore is in the signer's data directory and the node process never loads it. A *sustained* separated deployment also needs the signer to see the node's current chain, which is not built (§7); see below. |
| `node --signer`, node and signer share one wallet keystore | both processes | **yes** | **no** — the node still unlocks the wallet to scan and report |

The second row is a real limitation, and it exists for a specific reason: **`node.py` is not in
this task's write scope**. The node's wallet lifecycle (`_load_or_create_wallet`, `/api/accounts`
spending-status computed from `account.secret`) needs a full wallet and cannot be switched to
W-5's watch-only type from `wallet.py`/`cli.py`. So `node --signer` moves **the signing act** out
and leaves the node's wallet where W-3 put it. It is useful (an operator can rotate the signing
process, and the node's `/api/send` path is served by the service rather than by an in-line
proof – but the node still contains the seed), and it is **not** a secret-locality boundary.

The first row is what the slow CLI test exercises: the node process holds the public chain and a
different (unfunded) wallet, the signer subprocess holds the funded keystore, and the CLI process
holds neither. **What that test proves is one spend at a shared chain snapshot, and that is the
exact extent of the claim.** For a node to run continuously with this separation, the signer has
to see the node's current chain; today the signer reloads a chain file from its own data
directory, and a node that shares that directory will read `wallet.keystore` too (W-3 refuses a
chain beside a missing wallet). So a sustained separated deployment needs either a **watch-only
node mode** (a `node.py` change; W-5's own "node integration" row lists it as not done) or a
**chain feed to the signer** (not built, §7). Until one exists, the separated flow is a
demonstrated boundary and a manual workflow, not a ready deployment.

### 1.4 Tier 3 — a hardware wallet: **not reachable, and not faked**

No bridge was built and none is claimed. The reasons are properties of this proof system, not
budget:

1. **The prover is the wallet.** A spend proves a 1,024-member ring statement; the reference
   verification performs 5,830 ring multiplications over a 2-5 MB key stream and the accompanying
   digit tests, and the tagged proof is **23,808 bytes**. A secure element with hundreds of
   kilobytes of RAM and an APDU-style interface cannot run this prover as-is; the proof would
   have to be generated *somewhere* that is not the token.
2. **The device would need the ledger view.** Ring decoys and P0-1's value-adjusted statement
   come from the anchor ledger (`chain.note_values()`), and choosing the ring needs the pool.
   Today the signer reads the persisted chain; a hardware wallet would need a device protocol for
   that state, plus a policy for what the node may ask it to sign.
3. **Even a "hardware signing process" is a different project.** A USB HSM smartcard *could* host
   the `SignerService` role (tier 2.5), but that is a new device protocol, a constrained prover
   (or a changed proof system), side-channel analysis of the sampler, and an audit — C-10 already
   records that the Python signer cannot be constant-time and that the recovery-sampling loop is
   the unanalysed branch. Calling that "done" on the strength of a socket to a smartcard would be
   exactly the fake bridge this item says not to build.

[`docs/PROOF-BUDGET.md`](PROOF-BUDGET.md) §2 has the measured proof size and verification cost,
and §2.6 the proving cost (§4.3 prices what a succinct proof would need); C-10's review has the
constant-time caveat. Tier 3 is a research item, not an integration item.

### 1.5 The claim, in one sentence

**On Windows, the wallet passphrase can be kept in DPAPI instead of the environment; signing can
be delegated to a separate process over an authenticated loopback channel, and a node can accept
a spend it did not sign — proven with a real proof.** The node-integrated mode still holds the
seed in the node; the hardware-wallet tier is not done; §4 lists what the boundary does not
protect, and §7 lists what is not done.

---

## 2. Tier 1 in detail

### 2.1 The construction

```
passphrase --DPAPI(current-user, entropy=domain, UI_FORBIDDEN)--> protected blob
            + frame("radix/wallet-os-keystore/v1", (profile=1, blob))
            --> atomic 0600 file: <data-dir>/wallet-passphrase.dpapi   (~360 B, grows with the passphrase, bound 16 KiB)
```

- The **frame** uses the same canonical framing (`radix_core.encoding.frame`) as the W-3
  envelopes: strict tag, profile byte checked **before** any DPAPI call, exact lengths, no
  trailing bytes. An unsupported profile fails as "unsupported protection profile", not as a
  wrong passphrase.
- The entropy value is a constant **domain separator**, not a secret: it makes a blob protected
  by another program (or a future domain) fail to open rather than silently decrypting.
- `CRYPTPROTECT_UI_FORBIDDEN` means the signer/node fail instead of waiting on an invisible
  prompt — the same class of defect W-3 found when `stdin.isatty()` lied for Windows `NUL`.
- The file is written **atomically** (temp + `os.replace`, 0600, fsync) and bounded at
  `MAX_OS_KEYSTORE_FILE_BYTES = 16 KiB`, checked from the file's metadata before it is read.
- The wallet file is **byte-identical**: no persisted wallet format changed, so nothing on disk
  is invalidated and a node without the DPAPI file behaves exactly as before.

### 2.2 Commands

```text
# store (verifies the passphrase opens the wallet first)
python -m radix_testnet.cli --data-dir DATA wallet --keychain-store

# use it instead of a file/env passphrase
python -m radix_testnet.cli --data-dir DATA --wallet-passphrase-keychain node
python -m radix_testnet.cli --data-dir DATA --wallet-passphrase-keychain wallet
python -m radix_testnet.cli --data-dir DATA --wallet-passphrase-keychain signer

# inspect / delete the copy (the keystore is never touched)
python -m radix_testnet.cli --data-dir DATA wallet --keychain-status
python -m radix_testnet.cli --data-dir DATA wallet --keychain-remove
```

`--wallet-passphrase-keychain` and `--wallet-passphrase-file` together are refused: a source that
silently wins is how an operator ends up believing the wrong thing unlocked the wallet.

### 2.3 What tier 1 protects, measured and bounded

| property | holds? | why |
|---|---|---|
| the passphrase is not in an environment variable, a process listing, shell history or a 0600 plaintext file | **yes** — when `--keychain-store` is used instead | that was the W-3 unattended path's exposure |
| a **copied** `wallet-passphrase.dpapi` is useless on another Windows account or machine | **yes** | DPAPI decrypts under the logged-in user's master key; the entropy domain is also bound |
| a thief with the **wallet.keystore** and the DPAPI file on the *same live account* gets the wallet | **yes** — they get it | DPAPI is per-user, not per-process: any code running as that user can call `CryptUnprotectData` |
| a stolen backup of the data directory yields the wallet | **no** | it contains the keystore and the DPAPI blob; another account cannot unprotect the blob, so both are needed and the blob is unusable elsewhere |
| protection against a keylogger or memory access | **no** | unchanged from W-3; the passphrase is in process memory when used |
| protection against a compromised OS session | **no** | that session *is* the DPAPI user; compromise of it yields the wallet |
| macOS / Linux | **no** | backend absent in this build (needs a pinned keyring dependency) |
| hardware isolation / TPM attestation | **no** | DPAPI is software under the user profile; no hardware root is used or claimed |

**The honest one-line statement:** tier 1 removes the passphrase from the places W-3's unattended
path put it (environment, 0600 plaintext file, backups made of the data directory) and binds it to
the Windows user. It is **not** a defence against code running as that user, and it is not
hardware custody.

### 2.4 Why not `keyring`

`keyring`/`secretstorage` would give macOS Keychain and Linux Secret Service, but:

- it is a new runtime dependency, which this repository accepts only when it is pinned in
  `packaging/requirements/` and the SBOM is regenerated (`python scripts/generate_sbom.py --check`);
- the Linux backend often needs a D-Bus session and a keyring daemon, which is exactly the kind of
  environment this agent cannot test here; shipping an untested "supports Linux" claim is worse
  than a named refusal;
- DPAPI is reachable with `ctypes` and no dependency at all.

The interface is deliberately a small set of functions in `radix_core/wallet_keystore.py`
(`protect_os_passphrase`, `unprotect_os_passphrase`, save/load/remove) so a future backend adds a
profile byte and a platform branch rather than a new wallet format.

---

## 3. Tier 2 in detail

### 3.1 The architecture

```
             ┌────────────────────────────── signer process ──────────────────────────────┐
             │  wallet.keystore + DPAPI passphrase (or a 0600 file)                        │
             │  full Wallet — spend secret and one-time note secrets live HERE, only here  │
             │  SignerService: bound to 127.0.0.1:ephemeral, 32-byte token, one at a time  │
             │  reloads chain.json per request; signs; returns the PUBLIC wire payload     │
             └───────────────────────────────┬─────────────────────────────────────────────┘
                                             │  length-prefixed JSON over TCP loopback
                    (to, amount, fee, chain tip)  │  (spend_to_wire payload + signer pid)
                                             ▼
             ┌────────────────────────────── node / CLI process ───────────────────────────┐
             │  public chain only (node's own wallet may be unfunded or absent from funds) │
             │  Wallet.signer set → build_spend delegates; NEVER signs locally            │
             │  submits /api/tx (or /api/send → /api/tx under the hood)                    │
             └─────────────────────────────────────────────────────────────────────────────┘
```

The channel carries **exactly what a peer would send**: `(to, amount, fee, chain_tip)` one way
and the `spend_to_wire` transaction the other. The seed, the account secrets, the one-time note
secrets (`p = k + XOF(S)`), the proof masks and the tag witnesses never cross it.

### 3.2 The protocol

- **Transport:** TCP on an IPv4 loopback IP literal. A hostname or non-loopback address is
  refused **before binding** — a signing service reachable from the network is one leaked token
  away from a network wallet.
- **Framing:** 4-byte big-endian length + UTF-8 JSON. Request ≤ 64 KiB (a meta-address is 5,010
  characters), reply ≤ 2 MiB (a two-input wire payload measured 245,807 bytes in W-1; a one-input
  payload is ~60 KB). Empty or oversized frames are refused by name.
- **Authentication:** a 32-byte per-run token, compared with `hmac.compare_digest`. It is
  published in `signer.json`, mode 0600, which a loader refuses on POSIX if group/other can read.
  An unauthorised request is refused **before** any operation or chain load.
- **Ops:** `status` (fingerprint, pid) and `sign_spend`. Unknown ops, unknown fields and inexact
  types (`true`/`"100"`/`100.0` for an amount) are `bad_request` — two spellings of one request
  is how a signing policy would be bypassed.
- **Freshness:** every request reloads the persisted chain. If the caller passes `chain_tip`, a
  mismatch is refused ("stale anchor") rather than signed against an old state. The node path
  always passes its tip.
- **Serialisation:** one signing request at a time (one wallet, one chain snapshot). A second
  start on the same data directory is refused while a live service answers its descriptor.
- **Boundedness:** every field is bounded before work; error text is bounded and is never a
  traceback.

### 3.3 Fail-closed properties (each has a test)

| situation | behaviour |
|---|---|
| `Wallet.signer` set, service unreachable | `WalletError`; poisoned local provers prove no local signing happened |
| signer returns a malformed/short payload | `WalletError`, nothing submitted |
| signer returns a different fee | `WalletError`, nothing submitted |
| service token absent/wrong | `unauthorised` before any chain read or proof |
| service's chain snapshot older than the request's tip | `refused: ... stale anchor` |
| v1 asked for a replacement/cancellation through a delegated wallet | `WalletError` naming the limitation; **no** local fallback |
| `node --signer` where the service's wallet fingerprint differs from the node's | node refuses to start; `/api/send` would spend a different wallet |
| second signer on one data directory | refused while the first answers |

### 3.4 Measured cost

Best-of-five 20-call runs, this machine, genesis-only fixture chain, Rust prover:

| operation | measured |
|---|---|
| DPAPI protect (tier 1) | **0.27 ms** |
| DPAPI unprotect (tier 1) | **0.23 ms** |
| `status` round trip over loopback | **0.53 ms** |
| full persisted-chain reload in a sign request | **~3.7 ms** on the genesis-only fixture (`store.load_chain`, high-resolution timer; see the limit) |
| signing a 1-in/2-out spend (Rust) | **1,858 ms** |
| public payload JSON | **59,881 bytes** |

Scalability limits stated rather than discovered later:

1. The signer reloads the **whole persisted chain** per request (the state load is S-1's cost).
   On the genesis-only fixture that is sub-millisecond; on a production-size chain it is the full
   state-load time and will dominate a signing request. A later revision should keep a validated
   in-memory view and refresh by block hash; v1 chose correctness over that optimisation.
2. The protected payload is ~60 KB of JSON because the wire format is hex/base64 (`docs/PROOF-BUDGET.md`
   §2.3); a binary codec would cut it roughly in half with no cryptographic change.
3. One signer serves one wallet, one request at a time.

### 3.5 What the node can and cannot check about the service

The service is **trusted, not verified**. It holds the key, so it can pay anyone. The node-side
code re-decodes the payload, checks the fee it asked for, and the **chain** re-verifies the proof
against the value-adjusted statement from the ledger. But a node **cannot** detect a correctly
proven payment to a different address than the one it asked for — it never sees the one-time key
derivation. That is why v1 is loopback-only and why the next steps in §7 are signer-side policy
(amount caps, recipient allowlist, operator confirmation), not a stronger node check.

---

## 4. What this does NOT protect

Stated once, explicitly, so no claim is inflated:

- **Compromise of the user's OS session yields the wallet** in tier 1: DPAPI is per-user. The same
  is true of the signer token file and the signer process's memory if the attacker is that user.
- **`node --signer` keeps the seed in the node process** (node.py constraint; §1.3). Only the
  separated `sign` flow (or a future watch-only node mode) removes it.
- **The signer process is the new attack surface.** It holds the wallet for its lifetime, has no
  amount/recipient policy in v1, and answers any client with the token. A token holder can ask it
  to spend; that is the same trust as holding the key.
- **Python cannot reliably zeroize**, so the passphrase and seed live in process memory; W-3 and
  C-10 already record this.
- **No hardware root of trust, no attestation, no tamper resistance, no side-channel analysis of
  the signer process.** The Rust prover's LCG seeding (A3-C1) is still open and is not fixed here.
- **No network transport**: the service is loopback-only. A signer on another machine is not
  supported, and W-10 (air-gapped signing) is still open.
- **No multi-party custody**, no threshold signing (W-7 open), no policy engine.
- **No macOS/Linux OS keystore** in this build.
- **The DPAPI copy is a second copy of the passphrase, not a new wallet format.** Losing the OS
  user, changing the Windows profile or deleting the file loses that convenience copy; the
  written passphrase and the keystore remain the authoritative pair. A re-keyed wallet needs a new
  `--keychain-store`.

**Did W-4 weaken W-3?** No: the wallet file, KDF, cipher, nonce burn and atomic publish are
unchanged (`MAX_WALLET_FILE_BYTES`, canonical envelope, profile byte). The OS keystore adds an
*optional operator-created* copy of the passphrase under a different mechanism that was explicitly
requested with a flag; no default path changed and no plaintext path exists.

---

## 5. Operator procedure (Windows)

```text
# one-time: create the wallet as W-3 does (a terminal, or the two-key unattended path), then
python -m radix_testnet.cli --data-dir DATA wallet --keychain-store
# -> stored the passphrase in the OS keystore at DATA\wallet-passphrase.dpapi

# the node, with no passphrase in the environment or in a file:
python -m radix_testnet.cli --data-dir DATA --wallet-passphrase-keychain node

# a separate signing process (same wallet) for a node that should not open the wallet to sign:
python -m radix_testnet.cli --data-dir DATA --wallet-passphrase-keychain signer
# prints: signer listening on 127.0.0.1:PORT (pid N)
#          descriptor DATA\signer.json (0600; it holds the session token)

# in another shell: ask it for a signature and submit it (this process holds no key)
python -m radix_testnet.cli --data-dir DATA sign --to gramm1... --amount 100 --fee 10
python -m radix_testnet.cli mine

# or let the node's own /api/send delegate (same wallet; the node still unlocks it to scan):
python -m radix_testnet.cli --data-dir DATA --wallet-passphrase-keychain node --signer

# the separated, secret-locality shape: the FUNDED wallet lives only in SIGNER_DATA; the node
# process is given the public chain and a different wallet. For each spend the signer needs a
# CURRENT chain snapshot; a sustained deployment needs the chain feed in §7 (not built), and the
# test proves the single-spend boundary, not the deployment.
python -m radix_testnet.cli --data-dir SIGNER_DATA --wallet-passphrase-keychain signer
python -m radix_testnet.cli --data-dir SIGNER_DATA sign --to gramm1... --amount 100 --fee 10
```

Stop the signer with Ctrl+C; it removes `signer.json`. A killed signer leaves a stale descriptor;
the next `signer` replaces it after failing to get a status answer, and any client pointed at it
gets "unreachable".

---

## 6. Evidence index

| claim | evidence |
|---|---|
| DPAPI round-trips; tampered/truncated/foreign/unsupported envelopes are refused | `tests/test_wallet_os_keystore.py::test_a_passphrase_round_trips_through_the_os_keystore`, `::test_a_tampered_truncated_or_foreign_envelope_is_refused`, `::test_an_unsupported_protection_profile_is_named` |
| no backend on a platform is a named refusal, not a plaintext fallback | `::test_the_unavailable_platform_is_a_named_refusal_not_a_fallback` |
| the stored file is bounded and owner-only; the passphrase is not in plaintext in any file | `::test_the_stored_file_round_trips_is_bounded_and_owner_only`, `::test_the_passphrase_is_not_written_anywhere_in_plaintext` |
| the node starts with no env/file passphrase, reports the source, and never falls back | `::test_the_node_starts_from_the_os_keystore_with_no_env_or_file_passphrase`, `::test_a_refused_os_keystore_does_not_fall_back_to_the_environment` |
| CLI store/use/status/remove, wrong-passphrase refusal, no-wallet refusal, two-source refusal | `::test_the_cli_stores_uses_reports_and_removes_the_passphrase`, `::test_the_cli_refuses_to_store_a_passphrase_that_does_not_open_the_wallet`, `::test_the_cli_refuses_to_store_with_no_wallet`, `::test_the_cli_refuses_two_passphrase_sources` |
| descriptor round-trip, 0600, removal on stop, one service per data dir | `tests/test_wallet_signer.py::test_the_service_publishes_a_descriptor_and_removes_it_on_stop`, `::test_a_second_service_on_one_directory_is_refused`, `::test_the_descriptor_round_trips_through_its_file` |
| loopback-only, exact-token, unknown-op/field/type and stale-tip refusals | `::test_a_descriptor_refuses_a_network_address_and_a_weak_token`, `::test_the_wrong_token_is_refused_before_any_work`, `::test_unknown_operations_and_fields_are_refused_by_name`, `::test_a_stale_chain_tip_is_refused_rather_than_signed_against`, `::test_amounts_must_be_exact_json_integers` |
| a delegated wallet fails closed; bad terms/payloads/change accounts are refused; replacements/cancellations refuse | `tests/test_wallet_signer.py::test_a_wallet_with_an_unreachable_signer_fails_closed`, `::test_the_signer_request_carries_the_terms_and_the_chain_tip`, `::test_a_signer_that_changes_the_fee_is_refused`, `::test_an_undecodable_signer_payload_is_refused`, `::test_a_delegated_spend_cannot_choose_a_change_account`, `::test_replacement_and_cancellation_refuse_when_signing_is_delegated` |
| `node --signer` refuses a different wallet and delegates a matching one | `::test_the_node_command_refuses_a_signer_that_holds_a_different_wallet`, `::test_the_node_command_delegates_to_a_matching_signer` |
| `sign` submits the service-signed payload to `/api/tx` | `::test_the_sign_command_submits_the_payload_the_service_signed` |
| **signing happens outside the node process with a real proof** | `::test_a_spend_signed_in_another_process_is_accepted_by_a_node` (slow) |
| the operator-facing `sign` → `signer` → `/api/tx` path accepts a real signature | `::test_the_sign_cli_command_gets_a_real_signature_and_a_node_accepts_it` (slow) |
| no new dependency; SBOM unchanged | `python scripts/generate_sbom.py --check` |

---

## 7. What was not done, and what it would need

| item | why not | what it needs |
|---|---|---|
| **watch-only node mode** (secret never in the node in `node --signer`) | `node.py` is another agent's write scope; `/api/accounts` computes spent status from `account.secret` and the wallet lifecycle always builds a full `Wallet` | a node wallet option built from W-5's `WatchOnlyWallet` plus a node-side view of account spent status; then `node --signer` becomes a secret-locality boundary |
| **a chain feed for a signer in a separate data directory** (makes the separated `sign` deployment continuous) | the signer reloads a chain file from its own data dir; a live node that shares the dir also loads `wallet.keystore`, and a different dir goes stale and is refused by the tip check | a read-only chain snapshot interface (a copied/log-shipped database, or a small authenticated chain-feed RPC), plus its freshness policy. W-10's air-gap workflow would consume the same interface |
| **signer policy** (amount caps, recipient allowlist, operator confirmation) | v1 signs what the token asks | policy in `SignerService.handle_request` before proving, persisted alongside the descriptor, with its own tests |
| **replacement/cancellation through the signer** | the signer would need the original payload and the node's mempool state; a cancellation is a second proof | protocol ops carrying the original wire transaction, plus the same stale-anchor discipline |
| **macOS Keychain / Linux Secret Service** | no pinned keyring dependency; neither platform testable here | add `keyring` (or `secretstorage`) to the pinned set, regenerate the SBOM, add a backend profile byte and per-platform tests |
| **signer on another machine** (W-10's air-gapped / remote-signer variant) | loopback-only by design in v1; a network channel needs encryption, pairing, replay resistance and a considered threat model | a Noise/TLS channel with pinning (C-14's hybrid transport is reusable), a pairing procedure, and a signed-request expiry |
| **hardware wallet** | §1.4: the prover is the wallet | a changed proof system or an embedded prover, a device protocol for the ring/ledger view, and side-channel work; a research project |
| **zeroization / constant-time signer** | Python cannot reliably zeroize; the recovery-sampling loop is C-10's open branch; the Rust masks are now keyed by the proving transcript, which closed A3-C1 and C-10 C1 | the C-10 fix and A3-C1, then a measured review of the signer process |
| **multi-party / threshold custody** | W-7 is undecided | the W-7 decision; and SMILE has no aggregation primitive (W-1), so a threshold design is a construction question |

Reported, not worked around: none of the above is described as finished here, and the two
process-boundary tests are in the **slow** suite (real proofs, ~20 s total with the Rust backend
on this machine; minutes on the Python reference).
