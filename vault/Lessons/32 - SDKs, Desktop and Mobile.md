---
title: SDKs, Desktop and Mobile
tags: [lesson, module-5]
---

# 32 - SDKs, Desktop and Mobile

## What you will be able to do

- State the SDK contract: what a client sends, what the node does, and why no shipped SDK signs a transaction.
- Compare the Python, JavaScript/TypeScript and Rust SDKs: dependencies, coverage and how each is tested against a real node.
- Describe the three desktop applications, what each can and cannot do, how PyInstaller packages them, and why every build is unsigned.
- Describe the Android app accurately: a thin HTTP client with no keys and no proving, not a signed release, and currently no prebuilt download.
- Name the deliberately missing client features (mobile SDK, offline signing, local wallet) and why each is a decision rather than an omission.

## Before you start

Read [[29 - The Node, Miner and Transport]] for the node and its two HTTP surfaces, and [[30 - Wallet, Keys and Addresses]] for why a wallet's secret lives in the node. The reference note [[The Android App]] and the packaging note [[Packaging and Distribution]] are the vault summaries; `docs/API-REFERENCE.md` is the authoritative contract, and the SDK READMEs are the source for this lesson.

## Why this matters

The system layer is only usable if something can talk to it. The client/server boundary decides what is possible for a merchant, an exchange, a phone and a desktop user — and where the secrets are. A client that could sign would be a light wallet, with the spend key on the client; this project deliberately does not build one. Understanding that boundary is the difference between integrating with the node and misunderstanding what the token you were handed can do.

## The idea in one paragraph

The node exposes an authenticated HTTP contract, `/rpc/v1`, and the three SDKs are thin, typed clients for it. None holds a wallet or builds a proof: a "send" asks the node to build, sign and submit the spend from its wallet, and a client that built a transaction elsewhere posts it to `/rpc/v1/tx`, where the node verifies it and does not sign. The desktop applications are Tk windows that run the engine as a child process and are packaged with PyInstaller into unsigned executables; the Android app is a small Java UI that talks to the node's LAN-local `/api` surface and holds nothing. No prebuilt downloads are currently published, because the one earlier release was built before a consensus hard fork and is refused by current nodes.

## The SDK contract

The contract is `/rpc/v1` (Lesson 29): JSON over HTTP/1.1, authenticated by `Authorization: Bearer <token>`, no JSON-RPC, no batching, no subscriptions, no cookies, no CORS. `GET /rpc/v1` is the one route answered without a token. One token authorises everything including spending; there is no read-only token. TLS is mandatory for a non-loopback deployment, and all three SDKs refuse to send a token over cleartext HTTP to a non-loopback host unless explicitly overridden.

The division of work is the whole contract:

| Want to… | The SDK does | The node does |
|---|---|---|
| read chain state | builds `GET /rpc/v1/status`, `blocks`, `mempool`, `history` | owns the chain |
| get a deposit address | reads `accounts()[i].address`, **verifies it locally** | owns the wallet, derives the meta-address |
| send a payment | verifies the recipient, sends `{"to","amount","fee"}` to `/send` | selects notes, builds and **signs** the proof, submits |
| watch a deposit | polls `accounts()[i].balance` until it grows | scans the chain, owns the notes |
| submit a pre-built spend | posts the wire JSON to `/rpc/v1/tx` | **verifies**, does not sign |
| verify an address | full format + 72-bit checksum check, both kinds | decodes the lattice keys when it spends |

So "a client sends a transaction, and the node verifies" has two forms. On `/send`, the client sends a **payment instruction** and the node builds, signs and submits. On `/tx`, the client sends an **already-built wire transaction** and the node verifies and submits it. In both, the node is the authority and the client never holds a spend secret. No SDK can sign: a spend is a SMILE tagged ring signature over 1,024 members, needing the lattice parameters and the wallet secret, and both live on the node by design. A method named `send` is an RPC that says "sign and submit this from your wallet". The missing pieces are named: no signing in any language, no local wallet, no mobile SDK, no amount confidentiality (the SDK exposes `status().privacy` so a client cannot accidentally claim it).

## The three SDKs

| | Python (reference) | JS/TS | Rust |
|---|---|---|---|
| directory | `sdk/python/` | `sdk/js/` | `sdk/rust/` |
| dependencies | none (stdlib) | none (Node 18+ `fetch`, `node:crypto`) | `ureq`, `serde`, `serde_json`, `sha2`, `base64` |
| TLS | yes (`ssl`) | yes (`fetch`) | yes (`ureq` + rustls) |
| tokens | `from_token_file` / env | `fromTokenFile` / env | `from_token_file` / env |
| pagination | `Page`, `iter_*` | `page()`, `iterBlocks()` | `Page`, `iter_blocks()` |
| deposit/withdraw | `wait_for_deposit`, `send_and_confirm` | `waitForDeposit`, `sendAndConfirm` | `wait_for_deposit`, `send_and_confirm` |
| live test | pytest vs a real in-process node | `node --test` vs a real node | `cargo test` offline + live vs a real node |

All three cover the same operation set: descriptor, status, blocks, mempool, history, accounts, address book, settings, send, mine, submit raw transaction, replace, pagination, typed errors, rate-limit handling, address verification, deposit/withdraw helpers. Python also ships a **generated** client from the contract's OpenAPI 3.1.0 schema, with a drift gate; JS is dependency-free ESM with hand-written `.d.ts`; the Rust crate declares `forbid(unsafe_code)`.

### The live-node integration tests

Nothing is mocked: each suite starts a **real node with a funded wallet and a real prover**.

- **Python:** `tests/test_sdk_python.py` starts the node with `tests/rpc_support.py`, funds it with `tests/support.py::fund_node`, and exercises a real signed spend through the Rust prover. `sdk/python/tests` holds the offline units.
- **JavaScript:** `tests/test_sdk_js.py` starts a real funded node, sets `RADIX_RPC_SDK_URL` / `RADIX_RPC_SDK_TOKEN`, and runs `node --test`. Without those variables the live suite skips **with a message naming the driver**, rather than silently passing.
- **Rust:** `tests/test_sdk_rust.py` starts the node, sets the environment, and runs `cargo test --test live -- --ignored --nocapture`. `cargo test` alone runs offline units and ignores the live tests.
- **CI:** an `sdk` job has both toolchains, builds the prover, then runs all three suites against a live node. It exists because a real gap was found on 2026-12-03: `tests/test_sdk_rust.py` had been skipping on every CI run, so one delivered SDK had never been built in CI. A useful rule from that history: **a test that skips is not a test that passes.**

## The desktop applications

Three programs — `radix_desktop` `wallet`, `node` and `miner` — are **separate products**, not tabs of one application. Each runs the engine in this repository as a child process, and none starts, finds or talks to another.

| Application | Runs | Can | Cannot (yet) |
|---|---|---|---|
| **node** | the node engine on `127.0.0.1:8642`, P2P on the node's peer port | start/stop, show the log, open the data directory | no peer configuration UI, no wallet, no mining |
| **miner** | the mining engine against **its own chain** | mine continuously, show log and blocks | does not attach to the node application |
| **wallet** | one-shot `status` and `accounts` reads | show accounts and balances | **no sending**: the node is the signer |

The wallet window is read-only for an architectural reason: `gram send` posts to a node's `/api/send`, and the node signs from the wallet it holds; a standalone window has nothing to sign with, and a Send button would submit a request that spends someone else's wallet. The designed separation is the `gram signer` service (Lesson 30), which holds the wallet and signs for other processes over loopback; until the wallet app grows that role, it reads accounts and says why it cannot spend.

Each app has its own data directory — `%APPDATA%\Gram\<app>` on Windows, `~/Library/Application Support/Gram/<app>` on macOS, `$XDG_DATA_HOME/gram/<app>` or `~/.local/share/gram/<app>` on Linux — with `<app>` = `wallet`, `node` or `miner`, and `<app>/engine.log` for the engine's output. The wallet asks for its passphrase once and writes it to the child **over a pipe**, not on a command line, not to disk, and does not retain it.

### Packaging, and why it is unsigned

`scripts/build_desktop.py` builds the Rust prover, then produces `dist/gram-wallet`, `dist/gram-node` and `dist/gram-miner` (`.exe` on Windows) with **PyInstaller** in `--onefile --windowed` mode, runs each binary's `--selftest`, and **refuses to finish if a binary cannot start**. A windowed build has no console on Windows, so the self-test writes its report to a file. CI (`.github/workflows/desktop.yml`) builds on all three platforms and uploads `gram-desktop-<OS>` artefacts, each with a README saying it is unsigned, has no auto-update, and moves a testnet token with no value.

The binaries are deliberately **not attached to a release**: the release gate is closed until the cryptography is audited, and shipping a signed-looking installer for an unaudited consensus system would be the most misleading thing the repository could do. There is no auto-updater (in an unaudited client, an updater is a supply chain), no platform signing (Authenticode and notarisation need operator certificates), and macOS builds are per-architecture.

## The Android app

`android/` is a native wallet client: **one Activity with three dialogs**, Java, **no AndroidX, no Kotlin, no third-party libraries** — only the Android Gradle Plugin, which is why the APK is about 24 KB. Its screens are Main (node address, connection status, balance, one row per account), Receive (address plus a QR fetched from the node), Send (`POST /api/send`), History and Mine (`POST /api/mine`).

It is a **thin HTTP client holding no keys and doing no proving**; the node signs every transaction, and anyone on the same network can spend the same faucet. That is stated in the app's footer, in the Receive dialog, in `android/README.md` and in the vault. There is no encrypted storage because there is nothing to store, and no TLS because it talks to a LAN node over cleartext HTTP (`usesCleartextTraffic="true"`). Its `NodeClient` uses a **ten-minute read timeout**, because signing on the Python backend takes one to two minutes and a wallet that gave up after thirty seconds would report failure for a transaction that had actually succeeded — a wrong timeout is a correctness bug.

Delivery status, precisely: it is **not delivered as a signed release** (debug-signed, not reproducible, excluded from the reproducibility claim); there are **no prebuilt downloads at the moment**, because the one historical release asset was withdrawn after a consensus hard fork and is refused by a current node; build the APK locally with Gradle and verify with `aapt dump badging` and `apksigner verify`; it is not tested on a physical device; and there is no mobile SDK — the app is a UI client of the unauthenticated `/api` surface, not a reusable SDK.

## Worked example

**(a) One payment through an SDK.** `RadixClient.from_token_file("rpc-token", "http://127.0.0.1:8642")` sends the token only in the `Authorization` header. `receive_address(client, 0)` reads a 5,011-character `gramm1…` meta-address and verifies prefix, length, version, canonical payload and 72-bit checksum locally — catching typos, not a malicious key. `send_and_confirm(client, address, amount=10, fee=1)` posts `{"to": "<5,011 chars>", "amount": 10, "fee": 1}`; the node selects a note, builds a tagged ring signature over 1,024 members, submits it and returns an id; the request is not retried after a lost reply because the node may have executed it. The helper polls `/rpc/v1/history` until the entry is in a block; at 120 s per block one confirmation is about two minutes away, and 100 confirmations ("final by node policy") about 3.3 hours.

**(b) Sizes a client must handle.** A meta-address is 5,011 characters (the payment address 2,749, the public `short` id 16 hex characters). A request carrying one meta-address is at least 5,000 bytes before other fields, while the node's `/rpc/v1` body limit is 1 MiB — ten addresses in one request still fit. None of the SDKs truncates or normalises an address: a wrong length is a typed error.

**(c) Why no SDK signs, in bytes.** One proof is 23,296 bytes; producing it needs the full ring statement and the wallet's secret vector. The secret never crosses HTTP on any route, and the token is not a signing key. A client that could sign would need the lattice parameters, the wallet seed and a prover — a light wallet, a different product with a different threat model.

## Exercises

1. Draw the two request paths from client to ledger (`/rpc/v1/send` and `/rpc/v1/tx`) and mark which one the node signs and which it verifies.
2. Why can none of the SDKs sign a transaction? Answer once in terms of the wallet secret and once in terms of the proof.
3. Name one dependency difference among the three SDKs and one thing all three cover identically.
4. Why is the desktop wallet read-only? What would it sign with if it had a Send button, and what is the designed fix?
5. Why are packaged desktop binaries not attached to a release, and what does each binary's self-test prove?
6. Run `python -m pytest -q -o addopts="" sdk/python/tests tests/test_desktop_apps.py` from `C:\Radix`. Report the result and one property the desktop tests check that has nothing to do with a window.

## Answers

1. `/send`: SDK → `POST /rpc/v1/send {to, amount, fee}` → node selects notes, signs the tagged proof, submits → mempool → block. Node signs. `/tx`: SDK → `POST /rpc/v1/tx {envelope}` → node decodes, verifies proof/tags/anchor/balance/state → mempool. Node verifies; it does not sign.
2. The spend secret and one-time note secrets live in the node's encrypted wallet and never cross the HTTP contract, so a client has nothing to sign with; and a spend is a 1,024-member SMILE tagged ring signature with a 23,296-byte proof, requiring the lattice parameters and wallet secret, not just a token.
3. Dependencies: Python stdlib-only; JS dependency-free (Node 18+); Rust uses `ureq`, `serde`, `serde_json`, `sha2`, `base64`. All three cover the same operation set (descriptor through replace, pagination, typed errors, address verification, deposit/withdraw helpers) and none signs.
4. The node is the signer; `/api/send` asks the node to sign from the wallet it holds, so a standalone window has no secret and a Send button would spend someone else's wallet. The designed fix is the `gram signer` service over loopback (W-4), not yet used by the wallet app.
5. The release gate is closed until the cryptography is audited; a signed-looking installer for an unaudited consensus system would be misleading. `--selftest` proves the packaged executable starts and its engine imports work (writing its report to a file because a windowed build has no console); the build refuses to finish if a binary cannot start. It does not prove the cryptography is safe.
6. The suites should pass (the count is what the run reports). Desktop tests check the platform data-directory rules, the engine command for each app, that no app imports another, that nothing uses a shell, and that `--selftest` passes — all without a display.

## Where this lives in the code

- `sdk/README.md`, `sdk/python/README.md`, `sdk/js/README.md`, `sdk/rust/README.md` — the contract and the "what signs, where" tables.
- `sdk/python/radix_sdk/` — `client.py`, `flows.py`, `models.py`, `errors.py`, `addresses.py`, `generated_client.py`; `sdk/python/tests/test_offline.py`.
- `sdk/js/src/index.js`, `src/index.d.ts`; `sdk/js/test/address.test.mjs`, `sdk/js/test/live.test.mjs`.
- `sdk/rust/src/` — `client.rs`, `flows.rs`, `models.rs`, `address.rs`, `error.rs`; `sdk/rust/tests/live.rs`.
- `radix_desktop/` — `ui.py`, `engine.py`, `node_app.py`, `wallet_app.py`, `miner_app.py`, `paths.py`, `__main__.py`.
- `scripts/build_desktop.py` (PyInstaller build + self-test); `.github/workflows/desktop.yml`; `.github/workflows/ci.yml` (the `sdk` job).
- `android/README.md`; `android/app/src/main/java/com/radix/testnet/` (`MainActivity.java`, `NodeClient.java`, `Prefs.java`).
- `radix_testnet/node.py` — `RPC_V1_ROUTES` and `RPC_ENDPOINTS`; `docs/API-REFERENCE.md`, `docs/RPC.md`, `docs/DESKTOP.md`.
- Tests: `tests/test_sdk_python.py`, `tests/test_sdk_js.py`, `tests/test_sdk_rust.py`, `tests/test_sdk_api_reference.py`, `tests/test_desktop_apps.py`, `tests/test_rpc_codegen.py`.

## Checkpoint

1. What does a client send on `/rpc/v1/send`, and what does the node do with it?
2. Why does no shipped SDK sign a transaction, and what would it need to be able to?
3. Which three desktop applications exist, and which one cannot spend — and why?
4. What does the PyInstaller build do after producing a binary, and what does that check prove?
5. What is the Android app's honest description in one sentence, and what is its current delivery status?
