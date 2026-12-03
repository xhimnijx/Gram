# Naming: Gram, and the `radix` identifiers that stay

**Status:** decided 2026-12-03 by the owner. **Scope:** public identity only.

The project is **Gram**. The GitHub repository is `xhimnijx/Gram` (formerly `xhimnijx/Radix`; GitHub redirects the old
URL, and the documents in this rename's scope point at the new one). The public rename and the decision that internal
names stay are recorded here so that a reader who sees `radix_testnet` everywhere does not conclude that the rename was
left half finished.

## 1. The decision

> Rename what a person reads; keep what the machine reads.

* **Renamed:** the project name in prose, URLs, documentation titles, CLI help/version/error text and startup output,
  GUI/desktop window titles and the Android app label, package and citation metadata, and docstrings or comments where
  the word names the project.
* **Not renamed:** anything that is an identifier in the wire format, the hash/signature inputs, the package layout,
  the environment, the on-disk formats, the monitoring stack, or the installed service. Changing those would change
  bytes: every hash, every signature, every address checksum and every stored wallet/chain file was produced with
  `radix` inside it. It would also break existing installs, published metrics and generated artefacts.

The test applied to each occurrence was: *would a user read this string, or would code/format consume it?* When that
was unclear, the identifier was left alone and listed in §3/§5 rather than renamed.

Address prefixes are being handled in a separate change and are not part of this document.

## 2. What changed

| Area | What was renamed |
|---|---|
| Root documents | `README.md` title/prose/clone-and-release URLs/`cd Gram`, `SECURITY.md`, `TESTNET.md`, `DEPLOY.md`, `CITATION.cff` title and `repository-code`; a **Naming** section was added to `README.md` |
| `docs/` | Titles of `CONSENSUS-SPEC.md`, `WIRE-PROTOCOL.md`, `QUICKSTART.md`; prose in `DECISIONS.md`, `LWMA-REVIEW.md`, `PRIVACY-MODEL.md`; the program name and banner in `CLI.md`; `git clone`/`cd` and quoted startup output in `PACKAGING.md`, `RUNBOOKS.md`; a `docs/README.md` index row for this file; this file |
| `android/` | App label `Gram Testnet` (`res/values/strings.xml`), in-app text (`res/layout/activity_main.xml`), the `NodeClient` docstring, `android/README.md` |
| `sdk/` | README titles and package/type docstrings for the JS, Python and Rust SDKs; the three package descriptions (`package.json`, `pyproject.toml`, `Cargo.toml`); the Python example's argparse description |
| `radix_core/` and `radix_testnet/` | User-facing strings and docstrings only: CLI `prog` and `--version` display name (`gram-testnet`), the startup banner, the node startup line, the p2p refusal message, the wallet and explorer page titles/brand, the DPAPI and signing-service descriptions, and the OS-keystore error text |
| Wire vectors | `docs/vectors/wire-v5.json` was regenerated because a p2p refusal **reason string** is committed there. The refusal is unsigned cleartext JSON, so only the human-readable text (and the same text inside the frame hex) changed — no hash, signature or byte layout did |
| `archive/README.md` | One sentence noting that the old name was Radix; the archived documents themselves are untouched |

**Nothing in the wire format, the hash/signature inputs, the package layout or the on-disk formats changed.**
`python -c "import radix_testnet, radix_core"` still works, and the committed wire vectors still reproduce.

## 3. What deliberately did NOT change, and why

| Kept as `radix` | Why |
|---|---|
| Python packages `radix_core`, `radix_testnet` | Import paths used by every module and test; the owner kept the package layout |
| Distribution name `radix-core`, SDK distributions `radix-sdk` | Packaging identity coupled to the SBOM and release assets (see §4) |
| Environment variables `RADIX_*` | Operator-facing contract: scripts, systemd units, containers and CI set them by name |
| `NETWORK_MAGIC = b"radix-testnet-v1"` (and `radix-devnet-v1`, `radix-stagenet-v1`, `radix-mainnet-v1`) | Signed into messages and hashed into the genesis/chain identity |
| `PARAMETER_SEED`, `FAUCET_SEED`, `GENESIS_SEED` (`b"radix-testnet-…-v1"`) | Derive keys, notes and the published genesis; changing them changes the chain |
| Frame magic `b"RADIX"` and every `b"radix/…"` domain-separation tag | Hashed into proofs, addresses, transactions, the wallet files and the p2p handshake |
| `radix_*` Prometheus metric names, Prometheus job names, Grafana alert/dashboard names | Live monitoring contract; dashboards and runbooks reference the names |
| Rust crates `radix-lattice` (`radix_lattice`), `radix-sdk` (`radix_sdk`) | Crate/library names referenced from code and manifests |
| Address prefixes | Handled in a separate change |
| Linux service identity: `radix-node.service`, `radix-node.sysusers`, `radix-node.env.example`, user/group `radix`, `/opt/radix`, `/var/lib/radix`, `/etc/radix`, logrotate entry | Installed systems depend on these paths and account names; renaming them is a migration, not a text edit |
| HTTP/API contract identifiers: `radix-rpc`, `X-Radix-RPC-Version`, `X-Radix-Event*`, `X-Radix-Payment-Id`, `X-Radix-Delivery-Attempt`, `X-Radix-Signature`, p2p protocol string `radix-p2p/5`, node-key header `radix-testnet-node-key/1`, wallet-derivation marker `radix-wallet-derivation`, DB format `radix-state`, webhook `User-Agent` | Clients, peers and stored files parse these |
| Browser storage keys `radix-theme`, `radix-explorer-theme`; monitoring tag `radix` | Would silently reset user preferences / break dashboard queries |
| Windows executable `RadixTestnet.exe`, release artefacts (`RadixTestnet-linux`, `-macos`, `-android.apk`), data directory `%LOCALAPPDATA%\RadixTestnet`, PyInstaller spec `packaging/radix-testnet.spec` | Coupled to `packaging/`, `.github/workflows/release.yml`, recorded build hashes and existing users' wallets (see §4) |
| `sbom/radix-core-0.1.0.cdx.json`, lock-file comments, release-asset globs | Generated from the `pyproject.toml` name (see §4) |
| `archive/` documents (including their `Radix-…` filenames) | Historical records; rewriting a review of the old design to say "Gram" would falsify it |
| Checkout paths `C:\Radix`, `/mnt/c/Radix`, `%TEMP%\radix-runbook-…`; developer directory `.radix-demo` | Name the actual local checkout/directories the rehearsals ran in; renaming the text would make the commands wrong |
| Test wallet seeds `b"radix-…"`, tempfile prefixes (`radix-verify-`, `radix-prove-`, …), thread names (`radix-signer`, …) | Internal test data, never user-visible |
| `Radix2DitParallel` (Plonky3 DFT type) and `radix-2` (butterfly NTT) | Third-party API name and a mathematical term, not the project name |

## 4. Known follow-ups (deliberately not done in this sweep)

These would each require coordinated changes outside this rename's write scope, so they were left consistent with the
code rather than half-changed:

1. **`RadixTestnet.exe` and the packaged-app artefact names.** Renaming them means editing `packaging/build.py`,
   `packaging/radix-testnet.spec`, `packaging/version_info.txt`, `.github/workflows/release.yml`, `radix_testnet/store.py`
   (`default_data_dir`) and the recorded hashes in `docs/REPRODUCIBILITY.md`, then rebuilding and re-signing — and
   migrating users' existing `%LOCALAPPDATA%\RadixTestnet` wallets. The app data directory should keep its old name for
   compatibility even if the executable is renamed.
2. **`pyproject.toml` distribution name `radix-core`.** `scripts/generate_sbom.py` derives `sbom/radix-core-0.1.0.cdx.json`
   from it, CI runs `generate_sbom.py --check`, and the release workflow matches `radix_core-*.whl` /
   `radix-core-*.cdx.json`. Renaming it is a coordinated SBOM + lock-comment + CI change.
3. **Prose outside this sweep's write scope** still uses the old name or URL: `wire/js/*.mjs` (including the Node.js
   client's runtime refusal wording), `experiments/`, `audit/`, `wiki/`, `vault/`, `packaging/` comments, `deploy/`
   (dashboard titles and doc prose), `.github/`, `_github-setup/` (its copy-paste GitHub setup text still names the old
   repository URL), `PLAN.md`, and `packaging/requirements/*.lock` comments. They should be swept in a follow-up that can
   touch those directories.

## 5. Exact inventory of remaining `radix` identifiers

### Python / packaging
* `radix_core`, `radix_testnet` — import packages.
* `radix-core` — distribution name in `pyproject.toml`; also `radix_candidate_a_reference_core` (archived egg-info).
* `radix-sdk`, `radix_sdk` — SDK distribution/crate/import names across `sdk/python`, `sdk/js`, `sdk/rust`.
* `radix-lattice` / `radix_lattice` — Rust proof crate (`proof_rust/`).
* `radix-proof-harness` — archived Candidate-A Rust crate.

### Environment variables (operators set these)
`RADIX_BACKEND`, `RADIX_CHECKPOINT_SIGNERS`, `RADIX_CHECKPOINT_THRESHOLD`, `RADIX_DATA_DIR`, `RADIX_EXPECTED_GENESIS_HASH`,
`RADIX_GENESIS_SEED`, `RADIX_NETWORK`, `RADIX_NODE_HOST`, `RADIX_NODE_MODE`, `RADIX_NODE_P2P_PORT`, `RADIX_NODE_PORT`,
`RADIX_NODE_URL`, `RADIX_P2P_ALLOWED_KEYS`, `RADIX_P2P_DNS_SEEDS`, `RADIX_P2P_SECRET`, `RADIX_P2P_SEEDS`, `RADIX_PROVE_BIN`,
`RADIX_PRUNE_DEPTH`, `RADIX_RPC_SDK_TOKEN`, `RADIX_RPC_SDK_TOKEN_FILE`, `RADIX_RPC_SDK_URL`, `RADIX_RPC_TOKEN`,
`RADIX_TESTNET_UNATTENDED`, `RADIX_VERIFY_BATCH_BIN`, `RADIX_VERIFY_BIN`, `RADIX_WALLET_PASSPHRASE`,
`RADIX_WALLET_PASSPHRASE_FILE`; plus the removed debug variables still named in historical docs (`RADIX_DEBUG_VERIFY`,
`RADIX_DBG`, `RADIX_TRACE_DEBUG`).

### Wire constants and domain tags
* `NETWORK_MAGIC = b"radix-testnet-v1"`; `RADIX_NETWORK` selects `radix-devnet-v1` / `radix-stagenet-v1` /
  `radix-mainnet-v1`.
* Seeds: `b"radix-testnet-params-v1"`, `b"radix-testnet-faucet-v1"`, `b"radix-testnet-genesis-v1"`.
* Frame magic: `b"RADIX"` (`radix_core/encoding.py`, the archived Candidate-A harness, `b"RADIXVB1"` batch-verify magic,
  `b"RADIX/AES-256-GCM/NONCE-REGISTRY/V1"`).
* Domain tags: `radix/address/checksum/v1`, `radix/address/v1`, `radix/amount/blind/v1`, `radix/amount/value/v1`,
  `radix/audit-manifest/v1`, `radix/b/lattice/*`, `radix/b/setmembership/v1`, `radix/b/spend/v1`,
  `radix/b/value-shift/v1`, `radix/csprng/{v1,rekey}`, `radix/domain/{ring-signature,tagged-signature}`,
  `radix/leaf/v1`, `radix/lrs-message/v1`, `radix/launch-parameters/v2`, `radix/meta-address/checksum/v1`,
  `radix/nf-node/v1`, `radix/nonce/v1`, `radix/note/v1`, `radix/note-kdf/v1`, `radix/nullifier/v1`,
  `radix/one-time/v1`, `radix/output/v1`, `radix/p2p/{transcript,client-auth,server-auth}/v5`,
  `radix/p2p/{c2s,s2c,frame}/v5`, `radix/port/v1`, `radix/range/v1`, `radix/ring/v1`, `radix/ring-key/v1`,
  `radix/spend-pk/v1`, `radix/state-root/v1`, `radix/stealth/{hint,shift}/v1`, `radix/tree-empty-leaf/v1`,
  `radix/tree-node/v1`, `radix/txid/v1`, `radix/tx-statement/v1`, `radix/wallet/*`, `radix/wallet-file*/`,
  `radix/wallet-os-keystore/*`, `radix/wallet-secret*/`, `radix/watch-key/checksum/v1`, `radix/webhook/*`.
* On-disk/protocol markers: `radix-testnet-node-key/1`, `radix-wallet-derivation`, `radix-state`, `radix-p2p/5`,
  `radix-rpc`.

### Monitoring
* Metrics: `radix_chain_*`, `radix_disk_*`, `radix_node_*`, `radix_peer*`, `radix_peers`, `radix_relay_queue_refused_total`,
  `radix_store_*`, `radix_tip_lag_blocks`, `radix_verification_queue_*`, `radix_aead_nonce_reservations`.
* Prometheus/Promtail jobs `radix-node`, `radix-node-log`; Grafana alert names `RadixTipLag`, `RadixNoPeers`,
  `RadixMempoolSaturated`, `RadixDiskLow`, `RadixDiskCritical`, `RadixNotSyncing`, `RadixNodeDown`; dashboard
  `deploy/grafana/radix-node-dashboard.json`; monitoring tag `radix`.

### Deployment / packaging
* Linux: `radix-node.service`, `radix-node.sysusers`, `radix-node.env.example`, logrotate `radix-node`, user/group
  `radix`, `/opt/radix`, `/var/lib/radix`, `/etc/radix`, `/etc/radix/radix-wallet.passphrase`; Docker image
  `radix-node:0.1.0`, volume `radix-data`.
* Windows/desktop: `RadixTestnet.exe`, `RadixTestnet-linux`, `RadixTestnet-macos`, `RadixTestnet-android.apk`,
  `%LOCALAPPDATA%\RadixTestnet`, `packaging/radix-testnet.spec`, `RadixTestnet` strings in
  `packaging/version_info.txt`.
* Generated: `sbom/radix-core-0.1.0.cdx.json`, SBOM property names `radix:*`, release key file
  `radix-release-key.asc` (docs).

### HTTP / browser / p2p surfaces
* `X-Radix-RPC-Version`; webhook headers `X-Radix-Event`, `X-Radix-Event-Id`, `X-Radix-Payment-Id`,
  `X-Radix-Delivery-Attempt`, `X-Radix-Signature`; `User-Agent: radix-testnet-webhooks/1`, `radix-sdk-js/…`,
  `radix-sdk-python/…`, `radix-sdk-rust/…`.
* Browser `localStorage` keys `radix-theme`, `radix-explorer-theme`.

### Developer / historical
* Checkout paths `C:\Radix`, `/mnt/c/Radix`, `%TEMP%\radix-*`, `.radix-demo`; test seeds `b"radix-…"`; tempfile prefixes
  `radix-prove-`, `radix-verify-`, `radix-diff-`, `radix-w4-signer-`; thread names `radix-signer`, `radix-webhooks`.
* Android: the SharedPreferences file name `radix` (`Prefs.java`) and the Gradle `rootProject.name = "RadixTestnet"`
  (a build identifier; the user-visible app label is now Gram).
* `archive/candidate-a/Radix-*.md` / `Radix-*.py` filenames and their contents.
