# O-3: secrets, data-directory permissions and least privilege

**Status:** audited; the audit itself changed no product code. **F1-F4 are fixed** (post-audit,
2026-12-03): §1-§12 record the audit as performed -- their FAILS lines are the historical
finding -- and **§13 documents each fix, where it lives and the evidence it is green**. F5-F8
remain as documented findings. **Date:** 2026-12-03.
**Instrumentation:** `experiments/o3-audit/` (probes and the WSL runners),
`scripts/o3-linux-audit.sh` (the Linux run), and the tests in §11.

PLAN O-3's done-when is: *"a default install exposes no secret and no privileged port."* The
claim is negative, so this audit does not read the code and infer the answer. It starts a real
node on a temporary data directory **with no configuration file, no environment variable and no
flags**, inspects every file it created (bytes, not names), inspects the sockets it holds, and
records every file it writes and every process it starts. What was proved, and where, is in §1.
What could not be verified here is stated in §9 rather than smoothed over.

---

## 1. The verdict in one page

| claim | verdict | evidence |
|---|---|---|
| A default install creates only known files, and only two of them hold a secret (`node.key`, `wallet.keystore`) | **holds** | §3.1, `test_a_default_first_run_creates_exactly_the_known_files` |
| No secret **value** -- passphrase, recovery phrase, wallet seed, BIP-39 entropy, account spend secret, viewing secret -- appears in any file in a default data directory, searched as bytes | **holds** | §3.2, `test_a_default_first_run_writes_no_secret_value_in_plaintext_anywhere` |
| No secret value reaches `node.log`, stdout or stderr during a default start | **holds** | §3.2, `test_the_default_log_and_console_output_never_contain_a_secret` |
| The status/accounts routes publish no secret value | **holds** | §3.2, `test_the_default_status_routes_publish_no_secret_value` |
| A default first start with **no terminal** refuses (W-3) and leaves no wallet behind | **holds** | §3.3, `test_a_default_first_run_with_no_terminal_refuses_and_creates_no_wallet` |
| The default install binds only **127.0.0.1:8642** (HTTP) and **127.0.0.1:8643** (p2p) -- both loopback, both above 1024 -- and dials nothing | **holds** | §4.1, `test_the_default_install_binds_only_loopback_ports_above_1024` |
| The default start spawns no process and writes only inside its data directory | **holds** | §7.2, `test_the_default_start_spawns_no_process`, `test_the_default_start_writes_only_inside_its_data_directory` |
| Secret files are 0600 on POSIX | **holds on Linux** | §5.1, `test_posix_default_install_secret_files_are_owner_only` (ubuntu CI job) |
| The **data directory itself** is owner-only on POSIX | **FAILS** -- it is 0755 | **F1**, §8 |
| The Rust prover child does not receive the node's secrets | **FAILS** -- it inherits the whole environment, including `RADIX_WALLET_PASSPHRASE` | **F2**, §8 |
| The prover's secret-bearing request file is 0600 | **FAILS** -- it is 0644 (inside a 0700 directory) | **F3**, §8 |
| A group/world-readable wallet passphrase **file** is refused | **FAILS** -- it is only warned about, unlike every other secret-file input | **F4**, §8 |
| Windows secret files are protected by an ACL the node applies | **cannot be claimed** -- the node applies none; inherited ACL only | **F5**, §8 |
| The OS-keystore path never falls back to env/file/prompt | **holds** | §6.3, `test_asking_for_the_os_keystore_with_nothing_stored_does_not_fall_back` |

**One-line verdict (as audited):** on both platforms a default install publishes no secret and
binds no privileged port; on POSIX the *directory* and the *prover's temporary request file*
were not owner-only, the prover child inherited secret environment variables, and a broad-mode
passphrase file was only warned about. None of those four was a published secret on the default
path; all four are hardening defects that were pinned. **All four are now fixed; §13 has the fix
record and the evidence.** The rows and verdicts in §1-§12 are the audit-time state and are kept
as such.

What "default install" means here: a persisted node on a fresh data directory, created with no
`config.json`, no `rpc.json`, no `faucet.json`, no `webhooks.json`, no environment variable and
no wallet flag. On a terminal the wallet passphrase is typed at the W-3 prompt; the audit
simulates the console (a test process has none) and nothing else. A default install keeps the
wallet in the encrypted W-3 keystore; the passphrase is never written by the node (§2.2).

---

## 2. The secret inventory

### 2.1 Every secret the node can hold

| secret | where it lives | POSIX mode | Windows | default install? | protection / notes |
|---|---|---|---|---|---|
| **Wallet passphrase** | never written; typed at the prompt, or read from `--wallet-passphrase-file`, `RADIX_WALLET_PASSPHRASE[_FILE]`, or the Windows OS keystore | — | — | typed (never stored) | held in memory only for create/unlock/migrate; the node has no code path that writes it (scanned: it appears in no file, §3.2) |
| **Wallet recovery phrase / seed / spend secrets** | `wallet.keystore` (W-3 envelope: scrypt N=2¹⁷ profile 2 since C-10 M4 → AES-256-GCM) | **0600** | inherited ACL | **yes** | encrypted at rest; the phrase itself is in NO other file (scanned, §3.2). The default install's wallet is the protocol genesis wallet, whose phrase is derivable from the shipped `GENESIS_SEED` by design (`radix_testnet/params.py:79-110`; `docs/GENESIS.md`) -- so a *default* wallet is a public test wallet; the protection matters the moment the operator restores a private phrase |
| **p2p node identity private seed** | `node.key` (32-byte Ed25519 seed as hex) | **0600** (`p2p.py:874-894`) | inherited ACL | **yes** | written atomically through a 0600 temp file; a copied data directory is the same peer. Public half is `p2p.identity` in `/api/status` and the log |
| **Wallet passphrase, DPAPI copy** | `wallet-passphrase.dpapi` (Windows only, opt-in) | 0600 where POSIX modes apply | inherited ACL | no (`wallet --keychain-store`) | DPAPI current-user scope + domain entropy + `CRYPTPROTECT_UI_FORBIDDEN`; a missing/unreadable copy is a **refusal, not a fallback** (§6.3) |
| **Signer session token** | `signer.json` (opt-in signing process) | **0600**, and the loader **refuses** group/other-readable (`wallet.py:2977-3024`) | inherited ACL | no (`signer` command) | 32-byte per-run bearer token; loopback endpoint only; removed on clean stop; a killed signer leaves a stale descriptor (documented W-4) |
| **RPC bearer token** | operator-named `token_file` referenced by `rpc.json`, or `RADIX_RPC_TOKEN` | file: **refused** at startup if group/other-readable (`node.py:6676-6690`) | inherited ACL | no | authorises the whole `wallet` on the versioned RPC; re-read per request so rotation/revocation is a file edit; the environment alternative is documented as less safe |
| **Faucet source phrase** | operator-named phrase file referenced by `faucet.json` | **refused** at startup if group/other-readable (`faucet.py:350-367`) | inherited ACL | no | plaintext mnemonic that funds payouts; `docs/FAUCET.md` says dedicated wallet, 0600 |
| **Webhook HMAC secret** | `secret_file` (recommended) or inline `secret` in `webhooks.json` | file: **refused** if group/other-readable (`webhooks.py:367-401`); the inline container `webhooks.json` is **not** mode-checked | inherited ACL | no | signs every delivery; there is deliberately no unsigned mode. Inline `secret` is a plaintext key in a config file (F6 note, §8) |
| **Genesis seed** (network-wide, testnet) | `RADIX_GENESIS_SEED` (default is a public constant) | — | — | public default | a launch MUST set it (`docs/GENESIS.md`); it is a secret **only when the operator sets it**, and this build can read it only from the environment (F6) |

Secret *carriers* that are not files: the interactive prompt (stdin, never echoed), the
environment (§6), and **`wallet --restore "<phrase>"` on the command line** (F7) -- the last one
is visible in `ps`/`/proc/<pid>/cmdline` and shell history.

### 2.2 What a default install creates, measured

The probes in §10 start a real persisted node with no configuration. The file set is identical
on Windows and Linux; only the permission model differs.

| file | POSIX mode (Linux probe) | Windows `stat` mode | secret? | notes |
|---|---|---|---|---|
| `./` data directory | **0755** | n/a (0o777 fiction) | no | **F1**: should be 0700 on POSIX |
| `chain.json` | 0600 | 0o666 fiction | no | public ledger (SQLite file); 0600 is a side effect of the atomic-write helper, not a requirement |
| `chain.json.database` | 0600 | 0o666 fiction | no | format marker |
| `config.json` | 0600 | 0o666 fiction | no | whitelisted settings |
| `node.key` | **0600** | 0o666 fiction | **yes** | Ed25519 private seed |
| `node.log` | 0644 | 0o666 fiction | no | JSONL events; byte-scanned for every secret value -- none. Contains the wallet fingerprint and peer identity, which are public by design |
| `peers.json` | 0600 | 0o666 fiction | no | bounded address cache |
| `wallet-nonces.sqlite3` | 0644 | 0o666 fiction | no | domain-separated SHA-256 fingerprints of (key, nonce) -- an AES-GCM reuse oracle, not key material |
| `wallet.keystore` | **0600** | 0o666 fiction | **yes (encrypted)** | W-3 envelope around the wallet file |

Nothing else is created by a default start: no `wallet.mnemonic` (the pre-W-3 plaintext phrase
file), no `signer.json`, no `wallet-passphrase.dpapi`, no `rpc.json`/`rpc-token`, no
`faucet.json`, no `webhooks.json`, no `bans.json`, no `checkpoint.json`, no SQLite `-wal`/`-shm`
sidecars while serving. The set is asserted exactly by
`test_a_default_first_run_creates_exactly_the_known_files`, so a future file (especially a
future secret file) cannot appear without this audit being revisited.

**Windows mode bits are a fiction and are reported as such.** The table's "0o666 fiction" is
what `stat` returns for every file on Windows; no kernel enforces it. `os.open(..., 0o600)` in
the code is a no-op there; the real protection is the inherited DACL (§5.2).

### 2.3 What is *not* a secret (so a future reader does not treat it as one)

* `wallet-nonces.sqlite3` -- stores `sha256(domain || key || nonce)` fingerprints. It can
  detect a reused nonce; it cannot produce the key.
* `node.log`, `config.json`, `peers.json`, `bans.json`, `seeds.json`, `chain.json*`,
  `checkpoint.json`, `addressbook.json`, `settings.json`, faucet/webhook state -- no key
  material. `addressbook.json` is operator data (saved contacts) and belongs in backups, but it
  is not a credential.
* The wallet **fingerprint** (4 bytes of a domain-separated hash), the p2p **public** key, and
  block/transaction data are public by construction.
* `docs/RUNBOOKS.md` says the pre-W-3 `wallet.mnemonic` is a secret *if present*; this build
  never writes it and only reads one to migrate it, then removes it. An audit that finds one on
  disk is looking at a pre-W-3 install.

---

## 3. Evidence: a default install exposes no secret

### 3.1 Method

`tests/o3_support.py::first_run` performs the default first run: a persisted `Node`, a fresh
data directory, no config and no environment. The only test double is the console: `getpass`
and the "is there a real terminal?" check are replaced (a test process has no tty), so the real
`resolve_wallet_passphrase` prompt branch, the real W-3 keystore creation and the real file
writes run. The test asserts `node.wallet_passphrase_source == "prompt"`, which is the positive
control that no environment variable or file supplied the passphrase.

The values searched for are built by `o3_support.secret_values` from the live objects, in the
encodings a leak could use:

```
wallet passphrase (utf-8)
recovery phrase (utf-8)
BIP-39 entropy (raw)
wallet seed (raw)          wallet seed (hex)
account spend secret (encoded polynomials)   account viewing secret (raw)
p2p node-key seed (raw)    p2p node-key seed (hex)
```

`o3_support.byte_scan` reads every regular file under the data directory and searches bytes. It
never consults a file name, a JSON key or a class attribute. The one expected hit is the p2p
key seed in its own `node.key`; the test asserts the hit set is *exactly* `["node.key"]`, so
"allowed in its protected file" and "published elsewhere" cannot be confused.

### 3.2 Result

* All plaintext secret values: **zero files** (Windows and Linux runs agree).
* The p2p node-key seed: `node.key` only, as hex; the raw seed appears nowhere.
* `node.log`: no passphrase, no phrase, no seed, no spend secret. Positive control: the log
  really contains the startup events (`wallet.keystore_created`, the wallet fingerprint), so a
  clean log cannot be an empty file.
* stdout/stderr of the default start: no secret value. Positive control: `node.start` is
  present.
* `wallet.keystore`: contains the `radix/wallet-secret-file/v1` envelope tag and **not** the
  phrase, the seed or the passphrase. `wallet-nonces.sqlite3` is scanned too (no skipping).
* `/api/status` and `/api/accounts` JSON: no secret value; the status carries the fingerprint,
  which is the intended non-secret identifier.

### 3.3 The no-terminal default start

A packaged service has no terminal. With no passphrase source, `Node` refuses
(`StateError: ... no terminal to ask on and no unattended source is configured`) before it
creates any wallet. It has, however, already created the p2p identity -- so the honest file
inventory of a refused first start is `{node.key, node.log}`, not an empty directory (this
matches `docs/ABORT-PLAN.md`'s X-4 correction). `node.key` is 0600 on POSIX, nothing in
`node.log` contains its seed, and no `wallet.keystore` is created.

### 3.4 The trap this audit was written to avoid

The project has already been caught by a test that asserted no field was *named* `secret` while
the value was published in a differently-named field. A name-based test is not a test. So:

* the scan is on bytes, from the live secret values;
* `test_the_byte_scanner_finds_a_secret_in_a_differently_named_file` writes the passphrase into
  `innocent-config.json` under the key `note` and asserts the scanner **fails** that install;
* the prover findings (F2/F3) are also byte/value claims, not "does the code mention the word
  secret".

---

## 4. Ports and bind addresses

### 4.1 What a default install binds, measured

`node --data-dir X` with no configuration, in its own process
(`tests/o3_serve_probe.py`), recorded at `socket.bind`/`socket.connect`:

| socket | address | how it was measured |
|---|---|---|
| HTTP / GUI / RPC | **127.0.0.1:8642** | `server.socket.getsockname()` inside `serve_forever`, plus every `bind()` call |
| p2p listener | **127.0.0.1:8643** | the listener's own `getsockname()` |
| outbound connections | **none** (0 `connect()` calls) | every socket the stdlib creates during `serve()` is a recording subclass |

* Both ports are **> 1024**; neither is a privileged port. The test fails if either is below
  1024 or is not loopback.
* Both binds are the **literal loopback address**, not `0.0.0.0` and not the empty host. A
  socket bound to `127.0.0.1` cannot be reached through any other interface; this is kernel
  behaviour, not policy.
* The CLI defaults that produce them are asserted too (`--host 127.0.0.1`, `--port 8642`,
  `--p2p-port 8643`), as are `serve()`'s and `make_server()`'s function defaults. The desktop
  launcher uses the same config defaults and falls back to an **ephemeral** port (never a low
  one) if 8642 is taken.
* The only other shipped listener is the `signer` service, which is loopback-only by
  construction (`wallet.SIGNER_HOST = "127.0.0.1"`, refused before binding if given anything
  else) and defaults to an **ephemeral** port.

### 4.2 Why loopback is the right default

The default install is a desktop/testnet node, and the loopback bind is what makes its
unauthenticated legacy `/api` surface (`/api/send` signs from the node's wallet!) safe under
PLAN A-2's rule: the operating system is the access control, and that is only true if the
listener cannot be reached from the network. Conversely, the p2p listener must exist for a node
to be dialled, but a node that nobody configured should not be visible on the LAN either -- so
it too defaults to loopback, and a node with no seeds/peers dials nothing (§4.1, zero connects).
A network bind is always the operator's explicit choice (`--host 0.0.0.0`, `--p2p-host` on a
`p2p.Server`), and `serve()` prints a warning and disables `/api/send`/`/api/replace` when the
bound address is not loopback. A default that exposed the signing API to the LAN would be wrong
in exactly this product's threat model.

### 4.3 Caveat for multi-user POSIX hosts (stated, not a default-install secret exposure)

Loopback is not per-user on Linux: another local user can connect to `127.0.0.1:8642` and call
the unauthenticated `/api/send`. The default install is therefore a **single-user desktop**
posture (as `docs/API-REFERENCE.md`/`PLAN A-2` describe). On a shared host, configure `rpc.json`
with a bearer token (the authenticated `/rpc/v1` surface), or run the node as its own container
/ systemd user, or firewall the loopback port for other UIDs. This does not disclose a secret
value (the caller can *ask the node to sign*, not read the key), and it matches A-2's stated
model; it is listed here so the least-privilege claim is not broader than the code.

---

## 5. Data-directory permissions

### 5.1 POSIX: what was verified, and where

Verified on a real Linux filesystem (WSL Ubuntu, `/tmp`, umask 0022), not inferred:

* `wallet.keystore` and `node.key`: **0600** (owner-only).
* `chain.json`, `chain.json.database`, `config.json`, `peers.json`: 0600 (side effect of the
  atomic writer), `node.log` and `wallet-nonces.sqlite3`: 0644. Those contain no secret values
  (§3.2); the 0644 log is a metadata choice, not a disclosure.
* **The data directory itself: 0755 -- F1.** The node calls `mkdir(parents=True,
  exist_ok=True)` with no mode in every writer (`store.py:748` and four more sites,
  `wallet.py:2347,2523,2582,2936`, `log.py:43`, `p2p.py:877,2725`), so the directory inherits
  `0o777 & ~umask`. The secret *files* inside are 0600, so this does not publish their
  contents; it does let any local user enumerate the install, and under a permissive umask
  (000 is common in containers) it lets another user **write** in the directory -- replacing
  `wallet.keystore` or deleting `node.key`. The packaged systemd install does not have this gap
  (see below) because systemd creates the directory 0700.

`tests/test_testnet_secrets_default_install.py::test_posix_default_install_secret_files_are_owner_only`
runs on the ubuntu-latest CI job and asserts both the 0600 files and that the directory is not
group/other-WRITABLE (which passes today); the stricter owner-only directory requirement is
pinned by F1 and currently fails.

### 5.2 Windows: what is verified and what cannot be claimed

Windows has no POSIX mode bits: every file from a default install reports `0o666` and a chmod
sets no ACL. The node applies **no explicit DACL**. Measured on this machine (default `%TEMP%`
data directory, same inheritance as `%LOCALAPPDATA%`):

```
icacls wallet.keystore
  NT AUTHORITY\SYSTEM:(I)(F)
  BUILTIN\Administrators:(I)(F)
  <current user>:(I)(F)

(Get-Acl wallet.keystore).Sddl
  O:<user-SID>G:<domain-users-SID>D:(A;ID;FA;;;SY)(A;ID;FA;;;BA)(A;ID;FA;;;OW)
```

Both say the same thing: the file has **inherited** ACEs only (`(I)` / SDDL `ID`), for SYSTEM
(`SY`), Administrators (`BA`) and owner-rights (`OW`) -- no `Everyone` (`S-1-1-0`), no
`BUILTIN\Users` (`S-1-5-32-545`), no `Authenticated Users` (`S-1-5-11`). That is the
user-profile/temp ACL, inherited -- acceptable **where the data directory lives on a per-user
path**. `test_windows_secret_files_inherit_a_per_user_acl_not_a_broad_one` measures exactly this
from the SDDL (language-independent SIDs) on a real default install. But `--data-dir` can point
anywhere (`C:\radix`, a shared drive, `ProgramData`); then the secret files inherit that
location's ACL and the node neither refuses nor warns. That is **F5**: documented and measured,
not fixable portably from the Python process without writing a DACL (an installer `icacls` step
or a startup ACL warning are the real options). A test cannot call this a verified 0600, so no
test does.

### 5.3 What the packaged install adds (O-2)

`deploy/radix-node.service` runs as a dedicated unprivileged user and sets `UMask=0077`,
`StateDirectory=radix` with `StateDirectoryMode=0700`, `PrivateTmp=true`, `ProtectSystem=strict`,
`ProtectHome=true`, an empty `CapabilityBoundingSet`, `NoNewPrivileges=true`, `LimitCORE=0`,
and restricts address families to `AF_INET AF_INET6 AF_UNIX`. The wallet passphrase is a
`chmod 0600` file at `/etc/radix/radix-wallet.passphrase`, deliberately **outside** the data
directory (so a data-directory backup does not contain both halves); the unit documents that
the environment file must never hold it. The installer creates `/var/lib/radix` 0700
(`deploy/install-node.sh:124`). So the **packaged** default install is 0700/0600; the gap F1 is
the unconfigured `python -m radix_testnet.cli node` / PyInstaller run. `docs/PACKAGING.md` is
the O-2 document for the unit's hardening.

---

## 6. Secrets in the environment

### 6.1 Every `RADIX_*` variable the shipped code reads

The inventory is executable (`tests/test_testnet_secret_inventory.py::ENV_INVENTORY`): every
`RADIX_*` name appearing in `radix_testnet/` or `radix_core/` must be classified, so a new
secret environment variable cannot arrive un-audited. 18 names exist:

| variable | carries | exposure | non-environment alternative |
|---|---|---|---|
| `RADIX_WALLET_PASSPHRASE` | **a secret** (wallet passphrase) | shell history if exported inline; `/proc/<pid>/environ` (world-readable unless `hidepid`), `ps e`, `systemctl show`, container inspect, **crash dumps**, and **every child process** (F2) | `--wallet-passphrase-file` (0600) or the OS keystore (`wallet --keychain-store` + `--wallet-passphrase-keychain`) -- both implemented |
| `RADIX_WALLET_PASSPHRASE_FILE` | by-reference (a path); the file is the secret | leaks the location, not the value; the file itself is a plaintext secret | the flag `--wallet-passphrase-file`; prefer the OS keystore |
| `RADIX_RPC_TOKEN` | **a secret** (bearer token that authorises the wallet over `/rpc/v1`) | same environment exposures | `rpc.json` → `token_file` (0600); documented in `docs/RPC.md` as the recommended source |
| `RADIX_GENESIS_SEED` | **a secret once an operator sets it** (network genesis) | same environment exposures; a launch MUST set it (`docs/GENESIS.md`) | **none in this build** -- environment only (F6) |
| `RADIX_TESTNET_UNATTENDED` | policy flag | none (it is the second key that must be present before the two unattended sources are read) | — |
| `RADIX_P2P_SECRET` | retired; read only to warn | none | use `RADIX_P2P_ALLOWED_KEYS` (public keys) |
| `RADIX_P2P_ALLOWED_KEYS`, `RADIX_P2P_SEEDS`, `RADIX_P2P_DNS_SEEDS` | public keys / addresses | public | `seeds.json`, `allowed_node_keys=` |
| `RADIX_CHECKPOINT_SIGNERS`, `RADIX_CHECKPOINT_THRESHOLD`, `RADIX_EXPECTED_GENESIS_HASH`, `RADIX_NETWORK`, `RADIX_NODE_MODE`, `RADIX_PRUNE_DEPTH` | policy / public data | public | `config.json`, function arguments |
| `RADIX_PROVE_BIN`, `RADIX_VERIFY_BIN`, `RADIX_VERIFY_BATCH_BIN` | executable paths | not secrets, but they select code and that code inherits the child's environment (F2) -- an environment that can set this path can also read F2's environment | the packed binary path |

**Recommendations.** (1) The two settable **secret** variables that have a file alternative
should default to the file in every documented path: `RADIX_WALLET_PASSPHRASE` → passphrase
file or DPAPI; `RADIX_RPC_TOKEN` → `token_file`. Both alternatives already exist and are
tested. (2) `RADIX_GENESIS_SEED` has no file/OS-keystore alternative in this build; the launch
procedure should not depend on an environment variable for a network secret (F6). (3) The
shipped systemd unit already uses the passphrase file and says "DO NOT put the wallet
passphrase here"; the environment-file example carries only public/policy values.

### 6.2 The exposed argument: `wallet --restore "<phrase>"`

The recovery phrase is accepted as a command-line argument (`cli.py:1683`, and every runbook
prints it that way). Command-line arguments are readable by other local users via
`/proc/<pid>/cmdline`/`ps` (and, on Windows, by any process querying the process list), and they
are in shell history. The phrase is the wallet. There is no `--restore-file`/stdin alternative
in this build (**F7**). Recommendation: add a file/stdin source (mirroring
`--wallet-passphrase-file`), and warn when the argument form is used.

### 6.3 The keystore path is a refusal, not a fallback (the trap, tested)

Asking for `--wallet-passphrase-keychain` when no OS-keystore copy exists must not fall back to
the environment, a passphrase file, or the prompt. It does not: `cli._keychain_passphrase`
(`cli.py:135-157`) raises before any fallback, and `command_node`/`command_signer` never reach
`resolve_wallet_passphrase`. The test proves it on every platform by **booby-trapping both
fallbacks**: it sets `RADIX_WALLET_PASSPHRASE` + `RADIX_TESTNET_UNATTENDED` (a usable
environment passphrase) and replaces `resolve_wallet_passphrase` with an assertion, then asks
for the keystore -- and expects the keystore refusal. It also pins that the two-source form
(`--wallet-passphrase-keychain` + `--wallet-passphrase-file`) is refused rather than letting one
win. The `wallet --keychain-store` action verifies the passphrase opens the keystore before
storing it, so a typo cannot become a silent loss of the only copy.

---

## 7. Least privilege

### 7.1 The contract

| the node MUST be able to | the node MUST NOT |
|---|---|
| bind two loopback TCP listeners (8642 HTTP, 8643 p2p) | bind a privileged port (< 1024) by default |
| bind a wildcard/network address **only** when the operator says so | dial any address on a default start (no peers, no seeds, no DNS) |
| read and write its data directory (chain, keystore, key, log) | write anywhere outside its data directory |
| spawn one child type -- the Rust prover/verifier -- **only when proving/verifying** | spawn a shell, a miner, or any process at startup |
| inherit an environment for the child (currently; F2) | hand the child the wallet passphrase / RPC token / genesis seed |
| create a private temporary directory for one proof request | leave a secret-bearing temp file readable by group/other (F3) or behind on a hard kill |
| open SQLite files in its data directory | open raw sockets, AF_PACKET/AF_NETLINK, or listen on a network interface by default |
| run as an unprivileged user (systemd unit: no capabilities, `NoNewPrivileges`) | do anything requiring root |

### 7.2 What was measured

* **Sockets:** §4.1 -- two binds, zero connects, both loopback, both > 1024.
* **Processes:** `test_the_default_start_spawns_no_process` replaces `subprocess.run`/`Popen`
  with an assertion and performs the default start (wallet creation + `serve()`); it passes.
* **Writes:** `test_the_default_start_writes_only_inside_its_data_directory` installs a
  `sys.addaudithook` that records every `open` for writing plus `mkdir`/`rename`/`remove`/
  `chmod`/`link`/`symlink`/`shutil` path event, performs the default start, and asserts every
  path is inside the data directory (or is CPython writing its own `__pycache__`). The audit
  instrument has its own positive control: a write to a file outside the sandbox is recorded
  (`test_the_write_audit_instrument_records_a_write_outside_the_sandbox`). No `.tmp-*` file is
  left in the data directory (the atomic writers clean up).
* **Temp files:** all store/p2p temp files are created with `dir=<data dir>` (`store.py:749,
  1509,1960,2805,2861`, `p2p.py:878,2726`). The only temp files outside the data directory are
  the prover request/proof pair in the system temp directory (§7.3).
* **The packaged unit** adds the systemd hardening listed in §5.3; `CapabilityBoundingSet=`
  empty is the direct evidence that no privilege is needed.

### 7.3 The one child process: the Rust prover

`radix_testnet/rust_backend.py` runs `prove_request`/`verify_request` as a subprocess because
the proving secret must be in memory while a proof is generated (see W-4 §1.4). Measured
behaviour of one invocation:

```
argv      [ <binary>, <temp>/request.bin, <temp>/proof.bin, <8-byte seed as decimal> ]
          -> the wallet secret is NOT in argv (good; argv is world-readable on POSIX)
stdin/env the child inherits the node's ENTIRE environment                         (F2: defect)
request   request.bin CONTAINS the encoded spend secret, plaintext, on disk        (material)
file mode request.bin is 0644 inside a 0700 TemporaryDirectory (POSIX)             (F3: defect)
cleanup   the TemporaryDirectory is removed on success and on exceptions            (good)
hard kill a SIGKILL/power loss cannot run the cleanup: request.bin would remain     (inherent;
          bounded by fixing the protocol to pass the request over a pipe, or by a
          startup sweep of stale radix-prove-* directories)
```

The child is started with `capture_output=True`, `timeout=600`, `check=False` and without
`shell=True`, all asserted by `test_the_rust_prover_child_gets_no_secret_on_its_command_line`.
The two defects are pinned in §8 (F2, F3).

### 7.4 The GUI launcher

`radix_testnet.app.main` (the PyInstaller entry point) additionally opens the default browser
(`webbrowser.open`, config `auto_open_browser: true`) and can auto-mine if configured. Those
are the product's UI, not server-side privilege: the `node` CLI (the service path) prints and
opens nothing. The browser launch is a process the *node itself* starts, so "spawns no process"
in §7.2 is a claim about the node command, not about the desktop launcher's intentional
`open the wallet page` behaviour.

---

## 8. Findings

Four tests in `tests/test_testnet_o3_findings.py` were **expected to FAIL until fixed**; they
were the evidence, not a broken suite. They are fixed and green on both platforms (§13).
`scripts/o3-linux-audit.sh` runs them in a separate, clearly labelled step; its "EXPECTED RED"
message stays as the audit-time instruction and the script now prints the fix note when they pass.

| id | severity | finding | where | suggested fix | pinned by |
|---|---|---|---|---|---|
| **F1** | medium (hardening) | A default install creates its data directory **0755** on POSIX (`0o777 & ~umask`). Secret files inside are 0600, so no secret content leaks; but the install is enumerable by other users, and under a permissive umask (000, common in containers) other users can write in it -- replacing `wallet.keystore` or deleting `node.key`. The systemd package avoids it (`StateDirectoryMode=0700`); the unconfigured CLI/PyInstaller install does not. | `store.py:748` and the other `mkdir()` sites: `store.py:1508,1958,2850,2939`, `wallet.py:2347,2523,2582,2936`, `log.py:43`, `p2p.py:877,2725` | one helper: create with `mode=0o700` and `os.chmod(path, 0o700)` when the node created it; warn/refuse when an existing directory already has group/other bits. Call it from `Node.__init__` before any writer and from the standalone writers | `test_o3_f1_the_default_data_directory_is_not_owner_only` (POSIX, runs in CI) |
| **F2** | medium | The Rust prover/verifier child **inherits the node's whole environment**, so an unattended node hands `RADIX_WALLET_PASSPHRASE` (and `RADIX_RPC_TOKEN`/`RADIX_GENESIS_SEED` when set) to a child that needs no credentials. This is the environment exposure of §6 turned into a child-process exposure. | `rust_backend.py:199-204` (prove) and `:244-249` (verify): `subprocess.run([...], capture_output=True, timeout=600, check=False)` with no `env=` | pass a minimal explicit `env`: `{}` on POSIX; on Windows include `SYSTEMROOT` (and `WINDIR` if needed for the loader). Test that the prover still starts and proves with it | `test_o3_f2_the_rust_prover_child_inherits_the_wallet_environment` (all platforms) |
| **F3** | low (defence in depth) | The proving request, which **contains the spend secret in the clear**, is written with `Path.write_bytes` -- mode **0644** on POSIX (inside a 0700 temp directory, so not currently readable by other users; a future move of the temp directory, or a crash that leaves the directory, changes that). Also: a hard-killed prover leaves `request.bin` behind (`TemporaryDirectory` only cleans on normal/exception exit). | `rust_backend.py:193-196` (request write; same at `:237-241` for verify, which carries no secret) | create the file with `os.open(..., 0o600)` (the pattern already exists at `radix_core/wallet_keystore.py:361-381`); larger fix: pass the request over stdin/pipe instead of a file, which also removes the hard-kill leftover | `test_o3_f3_the_prover_request_file_that_carries_the_spend_secret_is_world_readable` (POSIX); the same test first asserts the file really contains the secret bytes, so the mode claim is about the file that matters |
| **F4** | medium | A **group/world-readable wallet passphrase file** is only warned about and the node starts anyway. Every other secret-file input refuses the same situation (RPC token, faucet phrase, webhook secret, signer descriptor). A wallet passphrase readable by another local user is the wallet; a log warning is not a control. | `node.py:998-1010` (`_read_wallet_passphrase_file`; the mode check prints and continues at `:1031-1037`) | raise `StateError` with the same wording the other checks use ("run `chmod 600 <path>` and start again") instead of printing | `test_o3_f4_a_group_readable_wallet_passphrase_file_only_draws_a_warning` (POSIX) |
| **F5** | low (documented) | On **Windows** the node applies no ACL, so `wallet.keystore`, `node.key`, `wallet-passphrase.dpapi`, `signer.json` and operator token/secret files are protected only by the DACL they inherit from the parent directory. Under the default `%LOCALAPPDATA%` that is the user profile (acceptable); under `--data-dir C:\radix` or a shared/ProgramData location it can be any ACL, and the node neither refuses nor warns. POSIX mode bits reported on Windows are a fiction (0o666). | no code site applies a DACL; the protection is "whatever the data directory inherited" | installer `icacls` step and/or a startup check that warns when the data directory's DACL grants a principal other than SYSTEM/Administrators/the current user; document the Windows model next to the 0600 claims | `test_o3_f5_on_windows_the_reported_posix_mode_is_not_a_permission_control` (Windows characterisation, passes) |
| **F6** | low (recommendation) | `RADIX_GENESIS_SEED` is a secret that a launch MUST set, and this build can read it only from the **environment** -- no file source, no keystore source. | `params.py:60-76` (read), `docs/GENESIS.md:79-90` (procedure) | add a 0600 `genesis-seed` file source (flag + data-dir file) and make the launch procedure use it; until then, document that a real deployment must keep it out of shell history/process listings | documented; inventory test asserts "no alternative" so the claim cannot silently become stale |
| **F7** | low (recommendation) | `wallet --restore "<phrase>"` takes the wallet recovery phrase as a **command-line argument**: readable by other local users (`/proc/<pid>/cmdline`, `ps`, Windows process queries) and kept in shell history. | `cli.py:1683`; runbooks print it this way (`docs/RUNBOOKS.md`) | add `--restore-file PATH` / stdin (mirroring `--wallet-passphrase-file`), warn when the argument form is used, and update the runbooks | documented; no test (the alternative does not exist yet) |
| **F8** | informational | `node.log` (0644) and `wallet-nonces.sqlite3` (0644) are group/other-readable on POSIX. They contain no secret values (§3.2); the log does contain the wallet fingerprint and peer identities (public) and addresses. | `log.py:45-67` (log append at `:64`, default file mode); SQLite default mode | with F1's 0700 data directory this is cosmetic; if the directory stays 0755, create the log 0600 (it is operator data) and rely on the nonce registry containing only fingerprints | documented |

*F6's inline-secret note:* `webhooks.json` may contain the HMAC key inline (`webhooks.py:455-
475`) and that file is not mode-checked, unlike `secret_file`. It is opt-in, docs recommend
`secret_file`, and it is not a default-install exposure -- listed here so the inventory is
complete rather than because it is a default-path defect.

---

## 9. What is verified where, and what could not be verified

### 9.1 Platform matrix

| property | Windows | Linux (WSL, native FS) | CI (ubuntu-latest) |
|---|---|---|---|
| file set of a default install | verified (probe + test) | verified (probe + test) | verified (`test_testnet_secrets_default_install.py`) |
| no secret value in any file / log / stdout | verified (bytes) | verified (bytes) | verified |
| POSIX 0600 on secret files | n/a (mode fiction, F5) | verified | verified |
| data directory 0700 (F1) | n/a | verified **fails** | will fail until fixed |
| default ports / bind addresses (real process) | verified | verified (isolated netns) | verified |
| no child process at startup | verified | verified | verified |
| writes only in data directory (audit hook) | verified | verified | verified |
| prover argv / request file / env | verified (env defect F2 reproduced) | verified (F2, F3 reproduced) | F2 fails; F3 fails |
| OS-keystore refusal-not-fallback | verified (Windows DPAPI path) | verified (named-unavailable path) | verified |
| Windows ACL reality | measured with `icacls`/SDDL and asserted with a per-user-ACL test | n/a | n/a (CI is Linux) |

The Linux run is `scripts/o3-linux-audit.sh` (copy to a native Linux filesystem -- `/mnt/c` is a
DrvFs mount that reports every file as 0777 regardless of ACL, so a mode test there would be
meaningless). On this machine the shared WSL distro also runs another task's
`radix-node.service` on 127.0.0.1:8642/8643; the default-port test was therefore verified in an
`unshare -n` network namespace (`experiments/o3-audit/wsl_netns_run.sh`), and on CI no such
service exists.

### 9.2 Not verified here

1. **Hard-kill cleanup (F3's leftover).** SIGKILL/power loss cannot be scheduled deterministically
   in this environment; the code path is read (`TemporaryDirectory` cleanup does not run), the
   normal and exception cleanup are tested, and the leftover is reported from the code rather
   than reproduced.
2. **A Windows data directory with a broad ACL.** Creating one (e.g. granting `Everyone`
   read access on `C:\radix`) needs an ACL modification this session did not make; F5 is
   reasoned from the measured default ACL + the absence of any DACL code.
3. **macOS.** No such machine; the OS-keystore backend does not exist there anyway
   (`OsKeystoreUnavailable`), and file modes are POSIX like Linux.
4. **A real second local user on POSIX** connecting to the loopback API (§4.3): reasoned from
   kernel loopback semantics, not exercised.
5. **The full test suite.** Other agents were actively editing `radix_testnet/node.py`,
   `log.py` and `deploy/` during this audit; the instruction was to run the auth, keystore,
   signer, rpc, faucet, webhooks, hygiene and O-3 modules only. The background: a concurrent
   change already altered the log-record shape (O-4 adds `level`), and any line number in this
   document is "at audit time" -- the pinned tests are the durable form of the claims.
6. **The GUI JavaScript and the Android client.** Out of scope; the GUI only calls the same
   `/api` routes tested here.

---

## 10. How to reproduce

```text
# the default-install probe (file set, modes, byte scan) on the current platform
python experiments/o3-audit/probe_default_install.py

# the default sockets, with a real node process and no configuration
python experiments/o3-audit/probe_ports.py

# the prover child: argv, env, request file, cleanup
python experiments/o3-audit/probe_prover_subprocess.py

# the O-3 tests that must be green
python -m pytest -q tests/test_testnet_secrets_default_install.py \
                     tests/test_testnet_least_privilege.py \
                     tests/test_testnet_secret_inventory.py

# the findings pins (expected red until F1-F4 are fixed)
python -m pytest -q tests/test_testnet_o3_findings.py

# the same on a real POSIX filesystem, from Windows: WSL, native /tmp, then CI-like run
wsl -d Ubuntu -- bash scripts/o3-linux-audit.sh
```

Expected after the fixes: the green-module run passes (platform-skipped checks aside), and the
findings run is **green as well** -- F1/F3/F4 proven on Linux and F2 on both platforms (F1/F3/F4
are POSIX-mode claims, so on Windows they are skipped, not passed). Before the fixes this
paragraph read "the findings run is red with exactly the four pinned defects on Linux (F1-F4) and
exactly F2 on Windows"; that was the expected-red state the fix existed to remove, not a broken
suite. The post-audit record is §13.

---

## 11. Evidence index

| claim | test |
|---|---|
| exact default file set; no plaintext phrase file; no opt-in secret files | `test_a_default_first_run_creates_exactly_the_known_files` |
| no secret **value** in any file (bytes; allowlist is `node.key` only) | `test_a_default_first_run_writes_no_secret_value_in_plaintext_anywhere` |
| log and console clean, with positive controls | `test_the_default_log_and_console_output_never_contain_a_secret` |
| POSIX 0600 for secret files; directory not group/other-writable | `test_posix_default_install_secret_files_are_owner_only` |
| no-terminal default refuses and leaves no wallet / no leaked key | `test_a_default_first_run_with_no_terminal_refuses_and_creates_no_wallet` |
| the passphrase really is the only thing that opens the keystore | `test_the_default_passphrase_is_what_opens_the_keystore_and_a_wrong_one_is_refused` |
| `/api/status` and `/api/accounts` carry no secret | `test_the_default_status_routes_publish_no_secret_value` |
| the scanner catches a value under an innocent name (the project's own trap) | `test_the_byte_scanner_finds_a_secret_in_a_differently_named_file` |
| keystore and nonce DB contain no plaintext phrase/seed/passphrase | `test_the_wallet_phrase_is_not_written_in_the_keystore_or_the_nonces_database` |
| default binds only loopback 8642/8643, nothing else, no egress | `test_the_default_install_binds_only_loopback_ports_above_1024` |
| all shipped default ports/hosts are unprivileged/loopback | `test_every_shipped_default_port_is_unprivileged_and_every_default_host_is_loopback` |
| launcher's busy-port fallback never picks a low port | `test_the_desktop_launcher_never_falls_back_to_a_privileged_port` |
| no process spawn at default start | `test_the_default_start_spawns_no_process` |
| writes only inside the data directory (audit hook, positive control) | `test_the_default_start_writes_only_inside_its_data_directory`, `test_the_write_audit_instrument_records_a_write_outside_the_sandbox` |
| prover argv has no secret; bounded capture/timeout; temp cleanup | `test_the_rust_prover_child_gets_no_secret_on_its_command_line` |
| `--backend rust` refuses rather than silently falling back to Python | `test_proving_is_never_silently_local_when_the_rust_backend_is_selected` |
| Windows secret files inherit a per-user ACL (SYSTEM/Administrators/owner only), and the node applies no DACL of its own (F5) | `test_windows_secret_files_inherit_a_per_user_acl_not_a_broad_one` (Windows) |
| every file-name constant and every `RADIX_*` variable is classified | `test_every_file_name_constant_the_node_writes_or_reads_is_classified`, `test_every_radix_environment_variable_is_classified` |
| inventory's "created by default" sets equal the measured sets | `test_the_inventory_matches_what_a_default_install_was_observed_to_create` |
| secret env vars name a non-environment alternative (or say they have none) | `test_every_secret_environment_variable_names_a_non_environment_alternative_or_says_it_has_none` |
| OS-keystore path refuses, never falls back to env/file/prompt | `test_asking_for_the_os_keystore_with_nothing_stored_does_not_fall_back` |
| the signer command refuses the same way | `test_the_signing_service_command_also_refuses_a_missing_os_keystore` |
| two passphrase sources refused on every platform | `test_asking_for_two_passphrase_sources_is_refused_on_every_platform` |
| an unaccompanied `RADIX_WALLET_PASSPHRASE` is refused (two-key rule) | `test_a_stray_passphrase_environment_variable_is_refused_without_the_unattended_opt_in` |
| every secret source the document lists exists | `test_every_secret_source_the_document_lists_is_actually_reachable` |
| F1-F5 | `tests/test_testnet_o3_findings.py` (four fixed regression pins, one Windows characterisation) and `tests/test_testnet_o3_fixes.py` (the helper, child-environment and stale-sweep mechanics; §13) |

## 12. References

* `docs/W-4-OS-KEYSTORE-AND-SIGNER.md` -- DPAPI tier, signer process, refusal-not-fallback.
* `docs/RUNBOOKS.md` -- W-3 wallet procedure, passphrase file, backup rules.
* `docs/RPC.md` -- token file vs `RADIX_RPC_TOKEN`, the bearer-token deployment steps.
* `docs/FAUCET.md`, `docs/WEBHOOKS.md` -- the other two opt-in signing secrets.
* `docs/GENESIS.md` -- why `RADIX_GENESIS_SEED` must be set for a launch and why the default
  wallet is a public test wallet.
* `deploy/radix-node.service`, `deploy/install-node.sh`, `docs/PACKAGING.md` -- the packaged
  install's 0700/0600 model and systemd hardening.
* `docs/API-REFERENCE.md`, `PLAN` A-2 -- loopback is the access control for the legacy `/api`
  signing routes.

## 13. Post-audit fix record (F1-F4)

All four pinned defects are fixed and the pins in `tests/test_testnet_o3_findings.py` are green.
§1-§12 above are deliberately kept as the audit wrote them; this section is the post-fix state.
Two supporting changes were needed that the audit did not record, and they are stated here rather
than folded silently into the fix: the helper cannot live in `store.py` (see F1), and the
broad-mode refusal makes two existing green tests use 0600 files (see F4 and "what the audit
missed" below). The mechanics of each fix also have unit-level guards in
`tests/test_testnet_o3_fixes.py`.

| finding | fix | where | pinned by / evidence |
|---|---|---|---|
| **F1** data directory 0755 | one helper, `ensure_private_directory()`: creates missing parents normally, creates the leaf, then `chmod(0o700)` so the result is exact (the `mkdir` mode argument is masked by the umask); an **existing** directory with group/other bits draws a loud once-per-process warning and is left alone (changing a directory the operator supplied is the operator's decision, and refusing would strand pre-fix installs). Called from `Node.__init__` for a persisted node *before* the first writer and from every former `mkdir` site: `store.py` (`atomic_write`, `_copy_file_atomically`, `_create_database_file`, `backup_state`, `restore_snapshot`), `wallet.py` (`keystore_nonce_registry`, `write_wallet_keystore`, `save_wallet_passphrase_in_os_keystore`, `_write_owner_only_file`), `log.py` (`Log.__init__`), `p2p.py` (`NodeKey.save`, `_atomic_write_text`). | new leaf module `radix_testnet/permissions.py` | `test_o3_f1_the_default_data_directory_is_not_owner_only` (Linux); the Linux probe now prints `./ dir mode 700`; `test_o3_f1_the_directory_helper_creates_0700_and_leaves_existing_directories_alone` (Linux) |
| **F2** prover child inherits the environment | both `subprocess.run` calls pass an explicit minimal `env`: `{}` on POSIX (the child is an absolute path and the Rust sources read only `std::env::args`), `SYSTEMROOT` + `WINDIR` on Windows (the loader needs them; neither is a secret). No inherited variable, so no `RADIX_WALLET_PASSPHRASE`/`RADIX_RPC_TOKEN`/`RADIX_GENESIS_SEED`, and the environment cannot select a different binary for the child either. | `rust_backend.py` (`_child_environment`, the `subprocess.run` in `prove` and `verify`) | `test_o3_f2_the_rust_prover_child_inherits_the_wallet_environment` (both platforms); `test_o3_f2_the_prover_child_environment_is_minimal_on_every_platform`; the probe with a passphrase in the parent environment shows `env passed to child {}` on Linux and `{'SYSTEMROOT': ..., 'WINDIR': ...}` on Windows; **a real proof still verifies on both** (`tests/test_testnet_rust_backend.py`: 7 passed on Windows and 7 passed on Linux/WSL with the rebuilt binary) |
| **F3** proving request 0644 | the request carrying the spend secret is created by an explicit `os.open(..., O_WRONLY\|O_CREAT\|O_EXCL, 0o600)` (+ fsync and, on POSIX, a `chmod` so the umask cannot change it), and the file is unlinked if the write fails; the enclosing temp directory is still removed on success and on every exception. `verify` writes its request and proof files 0600 for the same reason (they carry no secret). The hard-kill leftover the audit named is addressed by the audit's own suggested bounded remedy: `sweep_stale_workdirs()` removes `radix-prove-*`/`radix-verify-*` directories only when they are older than `STALE_WORKDIR_SECONDS` (1 h, > the 600 s child timeout), so it cannot race live work; it runs lazily once before the first proof/verify, **not** at node start, so the default-start "spawns no process / writes only in its data directory" measurements are unchanged. | `rust_backend.py` (`_write_owner_only_file`, `sweep_stale_workdirs`, both `prove`/`verify` temp-dir blocks) | `test_o3_f3_the_prover_request_file_that_carries_the_spend_secret_is_world_readable` (Linux; asserts the file really contains the secret bytes and is exactly 0600); the probe prints `request.bin mode 600`; `test_o3_f3_stale_prover_work_directories_are_swept_and_live_ones_are_kept` |
| **F4** broad-mode passphrase file only warned | **refused** with `StateError` before a byte is read, matching the RPC-token/faucet/webhook/signer wording: names the path and the mode, says what it holds, and says ``Run `chmod 600 <path>` and start the node again``. The refusal is built from path/mode metadata only and never contains the passphrase; the accepted 0600 path still prints the unchanged less-safe unattended warning. | `node.py` (`_read_wallet_passphrase_file`) | `test_o3_f4_a_group_readable_wallet_passphrase_file_only_draws_a_warning` (Linux, now expects the refusal); `test_o3_f4_a_broad_passphrase_file_is_refused_before_it_is_read` (Linux; monkeypatches `read_bytes` and fails if the broad file is read) |

### Verification matrix (post-fix)

| run | Windows (this machine, Python 3.12) | Linux (WSL Ubuntu, Python 3.14) |
|---|---|---|
| `tests/test_testnet_o3_findings.py` | 2 passed (F2, F5), 3 skipped (POSIX-only pins) | **4 passed (F1-F4)**, 1 skipped (Windows F5) |
| `tests/test_testnet_o3_fixes.py` | 2 passed, 2 skipped | 4 passed |
| `tests/test_testnet_secrets_default_install.py` + `tests/test_testnet_secret_inventory.py` + `tests/test_testnet_least_privilege.py` | 31 passed, 6 skipped combined with the two modules above | 34 passed, 2 skipped, 1 deselected only because another task's `radix-node.service` holds 127.0.0.1:8642/8643 in that WSL distro (the default-port test passed on Windows) |
| `tests/test_testnet_rust_backend.py` | 7 passed (real tagged proofs, Python verifier) | 7 passed after `cargo build --release` in the copy |
| wallet/keystore/signer suites | `test_testnet_wallet_keystore.py`, `test_wallet_keystore.py`, `test_wallet_os_keystore.py` 41 passed; `test_wallet_signer.py` 22 passed; `test_wallet.py` + seed/recovery/scan/real-flow 77 passed | keystore trio 25 passed / 16 skipped; signer 22 passed |
| broader regression (`chain_tool`, `s1_database`, `store_migrations`, `node`, `p2p`, discovery, peer identity/DOS/scoring, two nodes) | 155 passed | not re-run (source is platform-neutral; the O-3 suites cover the changed call sites) |

The Linux probe (`experiments/o3-audit/probe_default_install.py`) now prints `./ dir mode 700`
for a default install and still prints the same file set as the audit's inventory; the prover
probe (`probe_prover_subprocess.py`) prints `request.bin mode 600` and no inherited environment.
**Windows caveat, unchanged:** F1/F3 are POSIX-mode claims and are not verified on Windows
(POSIX modes there are the F5 fiction, 0o666/0o777); F2 is verified on Windows by the passing
real-proof tests and the child-environment test. CI's Linux run is what proves F1 and F3, exactly
as §9.1 said.

### What the audit missed (found while fixing)

1. **F4's fix has test fallout the audit's write scope could not see.** Two green tests in
   `tests/test_testnet_wallet_keystore.py` created passphrase files with the default mode and
   expected the node to accept them: `test_a_passphrase_file_is_accepted_and_warned` (the accepted
   file) and `_wrong_passphrase_file` (used by the wrong-passphrase and CLI refusals). Turning the
   warning into a refusal turns those red **on Linux only** (the mode check is POSIX). They now
   chmod 0600 where POSIX modes exist, so the wrong-passphrase test still tests the wrong
   passphrase and not F4's mode refusal. The audit did not record this; a fix that turned CI red
   on its first Linux run would have looked like a regression in the fix.
2. **The helper cannot live in `store.py` as suggested.** `log.py` is imported by everything and
   must stay leaf-like, and `p2p.py` deliberately has no dependency on the ledger module ("must
   not gain a dependency on the ledger module; the pattern is three lines"). A new stdlib-only
   leaf module, `radix_testnet/permissions.py`, is the only place all four writers can import from
   without a cycle; the audit's helper contract is unchanged.
3. **Warn-once is required for the existing-directory check.** `store.atomic_write` (and the other
   writers) run per file write, so a per-call warning would print thousands of identical lines on
   an upgraded 0755 install and drown the log. The warning is deduplicated per absolute path per
   process; the mode itself is not silently changed (see F1 row for the choice).
4. **Refusing before reading is stronger than "refuse instead of warn".** The old code read the
   passphrase file and then warned; the fix checks the stat first, so a world-readable secret file
   is never pulled into this process's memory. Pinned by `test_o3_f4_a_broad_passphrase_file_is_refused_before_it_is_read`.
5. **`verify` had the same `write_bytes` pattern for its proof file** (no secret in it, so not a
   finding), and the temp-file cleanup claim needed the exception path to be explicit: both are
   now 0600 and the request writer unlinks on failure (the `TemporaryDirectory` still does the
   directory-level cleanup).

### Still open (deliberately not in this fix)

* **F5** (Windows DACL), **F6** (`RADIX_GENESIS_SEED` environment-only), **F7**
  (`wallet --restore "<phrase>"` on argv): unchanged, documented findings.
* **F8** is mitigated, not removed: with the data directory now 0700 the 0644 `node.log` and
  `wallet-nonces.sqlite3` are no longer reachable by group/other, but their modes are still 0644
  as the audit recorded. If the directory stays broad (an existing pre-fix install: warned, not
  refused), the audit's note stands: create the log 0600 and rely on the nonce registry holding
  only fingerprints.
* A **pre-fix data directory that already exists 0755** is warned about, not repaired. That is the
  documented "refuse or warn loudly" option and it keeps existing installs starting; an operator
  who wants it fixed follows the printed `chmod 700 <path>`.
