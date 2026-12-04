# Installing Gram

**A post-quantum private-payment research prototype.** This document covers every way to install
it: from source, from the wheel, with `pipx`, the desktop applications, the hardened systemd service
and Docker. It says what is rehearsed and what is not, how to verify a download, what first run
looks like, where data lives, and how to upgrade and uninstall.

> [!WARNING]
> **Research prototype. No value. Not audited. Amounts are public.** There is no coin to buy, no
> network to join, no sale and no financial return. Nothing here is fit to move money, and the
> cryptography has not had a professional audit. Read [`SECURITY.md`](SECURITY.md) and
> [`STATUS.md`](STATUS.md) before installing, and [`OPERATORS.md`](OPERATORS.md) before running a
> node anyone else uses.

---

## 1. What you are installing

A local testnet node, a wallet, a miner, a CLI and three desktop applications. The cryptographic core
is a SMILE ring signature (ePrint 2021/564) over a lattice ring, plus a value-binding construction
original to this project. Amounts are public by design (decision D9); the effective sender
anonymity set is `n_V`, not 1,024; no confidentiality claim is made. The published claim level is
**at least 121-bit soundness under A1–A7 with the F1 floor (121–124 band, not 128)** — unaudited.
The review package is [`CRYPTOGRAPHER-GUIDE.md`](CRYPTOGRAPHER-GUIDE.md).

The installer **does not** make this safe to expose to the internet: the legacy `/api` surface has
no authentication, and the shipped deployments bind to loopback. See [`OPERATORS.md`](OPERATORS.md).

## 2. Requirements

| | |
|---|---|
| Python | **3.11+** for install and tests; the deployment path targets **3.12+** (Ubuntu 24.04's stock Python is 3.12; the installer checks). |
| Operating system | Windows, macOS and Linux. The hardened systemd path is Linux (Ubuntu 24.04+); Docker anywhere Docker runs. |
| Disk | A fresh node is small (single-digit MB); a long-lived archival chain grows with blocks. Plan disk space and monitor it ([`OPERATORS.md`](OPERATORS.md)). |
| Network | Outbound access for packages/wheels on install. The node itself works offline; peers are optional. |
| Rust | **Not required.** The Rust prover/verifier is the fast optional backend. Without it, `gram doctor` reports the Python reference backend, and proving is minutes-scale, not sub-second. |
| GUI | Tk for the desktop applications (ships with the python.org and Windows installers; on Debian/Ubuntu `sudo apt-get install python3-tk`). A node in `--window none` mode needs none. |

Runtime dependencies are exactly pinned (`cryptography==50.0.2`, `segno==1.6.6`). The full
dependency closure, SBOM and reproducible-build procedure are in
[`docs/REPRODUCIBILITY.md`](docs/REPRODUCIBILITY.md).

## 3. Install paths

### 3.1 From source (the review and development path)

```powershell
git clone https://github.com/xhimnijx/Gram.git
cd Gram
python -m venv .venv
# Windows: .\.venv\Scripts\Activate.ps1    Linux/macOS: source .venv/bin/activate
python -m pip install -e ".[test]"
gram --version
gram doctor
```

`-e` (editable) installs the source tree and its exact dependency pins. Use `.[test]` only if you
will run the test suite; `pip install -e .` is enough to run the product. The validated quickstart in
the top-level README covers this path.

The source-tree spelling also works without the `gram` console script, from the repository root:
`python -m radix_testnet` (no arguments starts the node and opens the wallet; with arguments it is
the legacy CLI), `python -m radix_testnet.cli status`, `python -m radix_desktop wallet`.

### 3.2 From the wheel

The build driver produces a deterministic, hashed wheel:

```powershell
# once per machine: the toolchain the build driver pins and verifies
python -m pip install --only-binary=:all: -r packaging/requirements/runtime.lock `
    -r packaging/requirements/build.lock
python packaging/build.py --only wheel
# dist/radix_core-0.1.0-py3-none-any.whl
# dist/build-manifest.json
# dist/SHA256SUMS
python -m pip install dist/radix_core-0.1.0-py3-none-any.whl
gram --version
gram doctor
```

The driver refuses to build if the installed toolchain does not match
`packaging/requirements/build.lock` rather than emit a wheel that cannot be reproduced; the error
message names the exact `pip install` line for your machine. The wheel contains the runtime packages
(`radix_core`, `radix_testnet`, `radix_desktop`), the GUI static pages and the `gram` console script,
so a clean-venv install is a complete install. Verify the hash before installing — see §4.

### 3.3 With pipx (isolated command-line install)

```bash
pipx install .                 # from a checkout of the repository
# or, from a built wheel:
pipx install dist/radix_core-0.1.0-py3-none-any.whl
gram --version
```

`pipx` keeps the install in its own virtual environment and puts `gram` on your `PATH`. The
distribution is named `radix-core`; `pipx list` shows the name it installed, and `pipx reinstall
<name>` / `pipx uninstall <name>` move or remove it. There is no PyPI publication; install from the
checkout or the wheel.

### 3.4 Desktop applications

The three desktop programs — wallet, node and miner — are separate applications, each with its own
data directory ([`docs/DESKTOP.md`](docs/DESKTOP.md)). Run them from a checkout with:

```powershell
python -m radix_desktop wallet
python -m radix_desktop node
python -m radix_desktop miner
python -m radix_desktop --selftest
```

To build native binaries (`dist/gram-wallet`, `dist/gram-node`, `dist/gram-miner`, `.exe` on
Windows): `python scripts/build_desktop.py --all` — it also builds the Rust prover and refuses to
finish if a binary cannot start. CI builds each platform natively
(`.github/workflows/desktop.yml`) and uploads **unsigned** testing artifacts:

| platform | CI artifact | what it is |
|---|---|---|
| Windows | `gram-desktop-Windows.zip` | the three `.exe` files and a README |
| macOS | `gram-desktop-macOS.dmg` and `.tar.gz` | a disk image and a portable tarball |
| Linux | `gram-desktop-Linux.deb` and `.tar.gz` | an installable package for `/usr/local/bin` and a portable tarball |

These are **unsigned** and deliberately **not attached to a release**. Windows SmartScreen will
warn; macOS Gatekeeper requires *System Settings → Privacy & Security → Open Anyway* for the first
launch. Installing the `.deb` puts the three programs on `PATH`; uninstalling removes them and
leaves the data directories. Each application creates its data directory on first run. There is no
auto-update.

The release workflow (`.github/workflows/release.yml`) also builds a native single-file binary
`RadixTestnet` (`RadixTestnet-windows-x64.exe`, `RadixTestnet-macos`, `RadixTestnet-linux`) and a
debug-signed Android APK. It smoke-tests each binary by starting it and reading `/api/status`. That
is a CI build-and-start check, not an install/upgrade rehearsal on a user machine.

### 3.5 Hardened systemd service (Ubuntu — the operator path)

Target: Ubuntu 24.04 LTS or newer, x86-64 or arm64, systemd, root/sudo, outbound network for
packages and pinned wheels. From the repository root:

```bash
sudo apt-get install -y git
git clone https://github.com/xhimnijx/Gram.git
cd Gram
sudo bash ./deploy/install-node.sh
```

The installer apt-installs the runtime packages, creates the unprivileged `radix` system user, copies
the tree to `/opt/radix` (root-owned, read-only to the service), builds `/opt/radix/.venv` from the
exact runtime lock, creates `/var/lib/radix` (0700 `radix:radix`) and a generated wallet passphrase
at `/etc/radix/radix-wallet.passphrase` (0600 `radix:radix`), installs and enables
`radix-node.service`, starts it, and **refuses to report success until `/api/status` reports a
chain, an encrypted wallet and a node identity**. The unit is hardened (no capabilities, strict
filesystem protection, seccomp allowlist) and binds `127.0.0.1` only. Upgrade with
`sudo bash ./deploy/upgrade-node.sh` (verified backup, verify-after-restart, automatic rollback);
roll back with `--rollback <timestamp>`.

Measured on the rehearsal machine: **21.6 s** end to end for the install; a successful upgrade
**5.19 s**; a failed upgrade detected and rolled back automatically in **40.5 s**. What was and was
not rehearsed (bare-metal Ubuntu 24.04, arm64, a real release-to-release upgrade, two-machine peers)
is stated in [`docs/PACKAGING.md`](docs/PACKAGING.md). The operator procedures are
[`OPERATORS.md`](OPERATORS.md) and [`docs/RUNBOOKS.md`](docs/RUNBOOKS.md).

> [!CAUTION]
> **Deployment caveat: the shipped service still enters through the legacy CLI.** The systemd unit
> execs `python -m radix_testnet.cli … node`, not the product `gram node`. The legacy first-run path
> creates the **repository-derived genesis wallet** (public phrase, no funds) on a fresh data
> directory and does not do the product's random-wallet creation or genesis-wallet refusal. Before
> the service holds testnet coins, with the unit stopped, create your own wallet in
> `/var/lib/radix`:
>
> ```bash
> sudo -u radix /opt/radix/.venv/bin/python -m radix_testnet.entry --data-dir /var/lib/radix \
>     wallet --new --wallet-passphrase-file /etc/radix/radix-wallet.passphrase --print-phrase
> sudo systemctl start radix-node
> ```
>
> or restore your own phrase with `… wallet --restore-file …`. This is a known deployment gap in the
> tree, not a security feature; the `gram` path is the product path.

### 3.6 Docker

```bash
docker build -t radix-node:0.1.0 .
docker run -d --name radix-node \
    -p 127.0.0.1:8642:8642 \
    -v radix-data:/var/lib/radix \
    radix-node:0.1.0
```

The image is multi-stage, digest-pinned, non-root (uid 10001), with a real `HEALTHCHECK` that
requires a chain, an open encrypted wallet and a node key. The first run generates the wallet
passphrase at `/var/lib/radix/wallet.passphrase` and prints its path — back it up separately from
the data volume. The container binds `0.0.0.0` internally so a published port reaches it; that
disables the unauthenticated `/api/send` route, and remote spending uses the authenticated `/rpc/v1`
surface ([`docs/RPC.md`](docs/RPC.md)). Publish on `127.0.0.1` unless you mean to expose it. The
Docker entrypoint has the **same legacy first-run caveat as the systemd service** (§3.5): create or
restore your own wallet in the volume before it holds coins. Docker build/run/upgrade/rollback were
rehearsed; details and limitations in [`docs/PACKAGING.md`](docs/PACKAGING.md).

## 4. Verifying what you downloaded

Builds are deterministic and hashed. `dist/SHA256SUMS` lists every artefact, and
`dist/build-manifest.json` records the environment that produced it (schema
`radix.build-manifest/1`, toolchain versions, `source_date_epoch`).

```powershell
# Windows: hash a file and compare with the SHA256SUMS line
Get-FileHash .\dist\radix_core-0.1.0-py3-none-any.whl -Algorithm SHA256
Get-Content .\dist\SHA256SUMS
```

```bash
# Linux / macOS: verify every listed file in the directory
cd dist && sha256sum -c SHA256SUMS        # macOS: shasum -a 256 -c SHA256SUMS
```

Rules that matter more than the command:

- **Get the hash from a second channel** (the release announcement or the person who gave you the
  file), not from the same directory you downloaded. A hash file that arrived with the artefact
  proves only that the transfer was not corrupted.
- **Check the manifest too.** Two builds of the same commit should be byte-identical only when the
  CPython patch version, PyInstaller version and architecture match; the manifest says whether they
  did ([`docs/REPRODUCIBILITY.md`](docs/REPRODUCIBILITY.md)).
- **Signing is optional and not currently published.** The release workflow can sign assets with an
  operator-supplied GPG key or Sigstore keyless when configured, and says which; there is **no
  signed release at the time of writing**, and the desktop builds are unsigned. Do not infer
  authenticity from a filename.

## 5. First run

Check the environment first:

```powershell
gram doctor
```

It runs five checks — `python` (3.11+), `runtime` (the packages import, the GUI static assets are
present, the crypto parameters derive), `data-dir` (writable), `ports` (HTTP and peer) and
`backend` (which prover is available). `ports` is **not** required: a port already in use is
reported as `[warn]` because a node may already be running. A **required** failure prints `[FAIL]`
and the command exits non-zero; a clean machine prints a `PASS` result line:

```text
gram doctor
  [ok]   python    3.12.10 (requires >= 3.11)
  [ok]   runtime   radix-core 0.1.0 (installed wheel); static wallet assets present; parameters derive (4 matrix rows)
  [ok]   data-dir  ... writable
  [ok]   ports     127.0.0.1:8642 free; peer 127.0.0.1:8643 free
  [ok]   backend   python selected; the Rust prover is unavailable (...), so proofs use the slow Python reference implementation (a first send takes about 2-3 minutes; build proof_rust for the ~1 s fast path)
  result: PASS (4/4 required checks passed)
  first coins: the genesis allocation is burned, so a fresh wallet starts with zero coins. Start `gram node`, then run `gram miner` ...
  TESTNET — research prototype, no value, not audited, amounts public
```

`gram doctor --json` prints the same results as one JSON object for scripts, including a
`first_coins` block (commands, maturity, whether this network allows empty-block mining).

Start the node and wallet:

```powershell
gram node
```

A fresh data directory: the node asks for the wallet passphrase **on the terminal** (twice, to
create the encrypted keystore, `0600`), generates a P2P identity key, and serves the wallet at
**<http://127.0.0.1:8642/>**. For an automated testnet the passphrase can come from a `0600` file
with `--wallet-passphrase-file` — less safe, and logged as such. The first start writes
`config.json` into the data directory. Expected status on a genuinely fresh node: `height: 0`, the
genesis tip, an empty wallet and a ring pool of 1,025 keys.

> [!IMPORTANT]
> **A stock fresh node has no coins; here is how it gets its first ones.** The genesis allocation
> is burned — no wallet can spend it ([`docs/GENESIS.md`](docs/GENESIS.md)) — so coins enter only
> as block rewards. On a fresh data directory `gram node` creates a **brand-new random wallet**
> (never the repository-derived genesis phrase, whose fingerprint would be public) and asks you
> for a passphrase. Start it, then mine coinbase-only blocks with `gram miner`: on an empty
> mempool the product mines consensus-valid coinbase-only blocks on **testnet/devnet only** and
> says so; the reward becomes spendable after `COINBASE_MATURITY=100` blocks. At the protocol's
> 120 s block target a first mature reward is an hours-scale matter, not seconds (early blocks are
> cheaper while difficulty is at the genesis target); `--no-empty` refuses coinbase-only mining.
> `gram miner --help` and `gram doctor` print this path. **Back up the wallet**: the encrypted
> keystore plus the passphrase, or the recovery phrase printed once with `--print-phrase` on the
> first start. The legacy `python -m radix_testnet.cli node` path still uses the old genesis
> wallet and refuses empty-mempool mining; the product path is `gram`.

Other entry points:

| command | what it does |
|---|---|
| `gram node` | run the node and the wallet window (`--window none` for headless, `--no-browser`); `--p2p-port PORT\|0\|-1` selects the peer port (0 ephemeral, -1 disabled); `--peer HOST:PORT` is repeatable; `--stop-after SECONDS` is a supervisor/test hook that stops cleanly instead of waiting for a signal; `--print-phrase` prints the new wallet's recovery phrase once on a fresh directory; `--allow-genesis-wallet` allows the public repository wallet on testnet/devnet only |
| `gram wallet` | accounts, balances and addresses; `--new` creates a new random wallet without a node (`--print-phrase` prints its recovery phrase once), and `--restore`/`--restore-file`/`--encrypt`/`--plan`/`--keychain-*` work as before |
| `gram gui` | open the wallet UI against a running node |
| `gram status` | height, tip, mempool, backend, parameters |
| `gram miner` | mine the node's mempool (`--once` for one block); on an empty mempool the default is a consensus-valid coinbase-only block (testnet/devnet only; `--no-empty` refuses) |
| `gram config` | print effective configuration; `--init` writes a default `config.json` |
| `gram version` | version |

A safe first-run check that starts the node, creates a random wallet, serves it and stops cleanly
(useful in a script or on a CI box; use a throwaway data directory):

```powershell
# passphrase file must be 0600; it is the less-safe unattended source
gram node --no-browser --window none --port 8644 --p2p-port -1 `
    --wallet-passphrase-file C:\secure\passphrase.txt --stop-after 5 --data-dir .\probe-data
# ... "stopped cleanly at height 0; state persisted to ..." and exit 0
```

For a node without the console script, the equivalent source-tree commands are
`python -m radix_testnet` (no arguments: node and wallet) and `python -m radix_testnet.cli <command>`.
The full command and RPC map is [`docs/CLI.md`](docs/CLI.md); the HTTP contract is
[`docs/RPC.md`](docs/RPC.md).

**The testnet banner is not boilerplate.** `TESTNET — research prototype, no value, not audited,
amounts public` is on every surface because a wallet over unaudited cryptography that looks finished
is how people get hurt. Do not remove it from a deployment.

## 6. Data directory and configuration

The default data directory is per-user:

| platform | path |
|---|---|
| Windows | `%LOCALAPPDATA%\RadixTestnet` |
| Linux | `$XDG_DATA_HOME/RadixTestnet` (usually `~/.local/share/RadixTestnet`) |
| macOS | `$XDG_DATA_HOME/RadixTestnet`, else `~/.local/share/RadixTestnet`; the desktop applications use `~/Library/Application Support/Gram/<app>` ([`docs/DESKTOP.md`](docs/DESKTOP.md)) |

Override with `gram --data-dir PATH <command>` or the per-command `--data-dir`. The systemd install
uses `/var/lib/radix`; Docker uses the mounted volume at `/var/lib/radix`.

The data directory holds the chain (`chain.json`, a SQLite database despite the historical name),
the encrypted wallet (`wallet.keystore`), the P2P identity (`node.key`), peer/ban stores, the node
log and `config.json`. **Treat it as the only copy of the chain** — there is nothing to re-sync from
— and back it up; the wallet passphrase is deliberately **not** in the data directory, so back it up
separately. Files are created `0600` in a `0700` directory; a broadened directory is warned about.

`config.json` (defaults; command-line flags override it):

```json
{
  "host": "127.0.0.1",
  "port": 8642,
  "log_level": "info",
  "auto_open_browser": true,
  "auto_mine": false,
  "auto_mine_interval": 3.0,
  "node_mode": null,
  "prune_depth": null
}
```

`gram config` prints the effective configuration (file path, host/port/p2p port, auto-mine,
storage mode, resolved backend, data directory, network). `gram config --init` writes a default file;
`--force` overwrites an existing one. A malformed config falls back to defaults rather than refusing
to start — it is a convenience, not a security boundary. `--network` selects the network name;
**mainnet is refused while the launch gate is closed** (decision D22), and a node started against it
will not run.

## 7. Upgrade and uninstall

**Source / wheel / pipx.**

```powershell
# stop the running node first; then
git fetch --tags && git checkout <release-tag>
python -m pip install -e ".[test]"     # or: pip install --upgrade <new-wheel>.whl
gram doctor
```

An upgrade replaces code, not data; the data directory is untouched. A chain written by a newer
schema is refused by name by an older node (forward-only state), so downgrade means restoring a
verified backup — see [`docs/RUNBOOKS.md`](docs/RUNBOOKS.md) §5. `pipx reinstall` (checkout) or
`pipx upgrade gram` moves a pipx install.

**systemd.** `sudo bash ./deploy/upgrade-node.sh` (from the new release checkout) takes a verified
chain snapshot and a full data-directory archive, swaps code, restarts, compares wallet fingerprint,
node identity, height and tip, and rolls back automatically on failure. List and use recorded
backups with `--list` and `--rollback <timestamp>`. Never run the installer over a live install. The
upgrade also swaps the systemd unit, so review unit changes when the release notes say so.

**Uninstall.**

- systemd: `sudo systemctl disable --now radix-node`, remove
  `/etc/systemd/system/radix-node.service`, `/opt/radix`, `/usr/lib/sysusers.d/radix-node.conf` and
  the `radix` user; `/var/lib/radix` and `/etc/radix` are **data** — remove them only if you mean to
  destroy the chain and wallet (back up the passphrase first).
- Desktop: uninstall the package (or delete the three binaries/`.app`/`.exe`); data directories are
  left in place.
- pip/pipx: `pip uninstall radix-core` / `pipx uninstall gram`; this touches no data directory.
- Docker: `docker rm -f radix-node` removes the container; the named volume `radix-data` (chain and
  wallet) remains until you `docker volume rm` it.

## 8. Troubleshooting

| Symptom | Cause and fix |
|---|---|
| `cannot use the rust backend: the rust prover is not built, and it is the default` | The fast backend is an opt-in build. Either build it (`cd proof_rust && cargo build --release --bin prove_request --bin verify_request`) or start with `--backend python`; `gram doctor` reports which backend is available. |
| `No module named radix_testnet` | You are outside the checkout without installing. Run `python -m pip install -e .` from the repository root (or install the wheel), then use `gram`. |
| `gram: command not found` after a wheel install | The wheel predates the console-script packaging, or the scripts directory is not on `PATH`. Reinstall the current wheel into a virtualenv, or run from a source checkout. |
| `Failed at step EXEC spawning …: No such file or directory` (systemd) | `/opt/radix/.venv/bin/python` missing: the install did not finish or `/opt/radix` moved. Reinstall on a clean install, or use the upgrade script's backup/rollback. |
| Node starts but `/api/status` reports `wallet.fresh: true` after a restart | The wallet was not found and a new one was created. Stop, restore the wallet keystore and its passphrase from backup; do not keep running with the fresh wallet. |
| `cannot start: this data directory holds the repository-derived genesis wallet …` | The first-run wallet is now random; a data directory carrying the public genesis wallet is refused by default. Use a fresh data directory (a random wallet is created) or `gram wallet --restore-file` your own phrase. On testnet/devnet only, `--allow-genesis-wallet` runs it as an explicitly announced experiment (public phrase, no funds, no privacy). |
| `a wallet passphrase is required …, but there is no terminal` | The passphrase file the systemd unit passes is missing or unreadable by `radix`. Restore it (`0600 radix:radix`); do not create a new wallet. |
| `a wallet passphrase is required to create a new wallet, but there is no terminal to ask on` | `gram node` needs a terminal for the first run so it can ask you to set the wallet passphrase. Run it in a console, or for an automated testnet pass `--wallet-passphrase-file <0600 file>` (less safe: a file can be read by other processes and copied into backups; see [`docs/RUNBOOKS.md`](docs/RUNBOOKS.md) W-3). |
| Port 8642 already in use | Another node is running, or `gram doctor` says the port is busy. Stop the other process, pass `--port`, or use `--data-dir` for a second isolated node. |
| Desktop window does not open / Tk error | Tk is missing: `sudo apt-get install python3-tk` (Linux). On a headless box use `gram node --window none` and the CLI. |
| Windows SmartScreen / macOS "unidentified developer" | Expected for unsigned prototype builds. See §3.4; do not disable platform security globally. |
| Wallet balance zero on a "successful" start | Expected on a fresh chain: the genesis allocation is burned. Run `gram miner` against the running node — on an empty mempool it mines coinbase-only blocks (testnet/devnet) — and the reward becomes spendable after 100 blocks. |
| Wallet passphrase lost | The keystore cannot be opened. Restore the wallet from its recovery phrase (`gram wallet --restore`, see [`docs/RUNBOOKS.md`](docs/RUNBOOKS.md) §7) and the chain from backup; a phrase alone on an empty machine produces an empty wallet. |

For systemd, Docker and upgrade failures, the deeper table is in
[`docs/PACKAGING.md`](docs/PACKAGING.md) §Troubleshooting, and the incident procedures are in
[`docs/RUNBOOKS.md`](docs/RUNBOOKS.md).

## 9. Where to go next

1. [`OPERATORS.md`](OPERATORS.md) — running a node or miner: service, ports, firewall, monitoring,
   logs, backups, restart/upgrade, seed/DNS, security posture, incidents.
2. [`CRYPTOGRAPHER-GUIDE.md`](CRYPTOGRAPHER-GUIDE.md) — the review package: what to verify, what is
   unproven, how to attack it, how to report.
3. [`docs/CLI.md`](docs/CLI.md) and [`docs/RPC.md`](docs/RPC.md) — the command and HTTP contracts.
4. [`docs/PACKAGING.md`](docs/PACKAGING.md), [`docs/RUNBOOKS.md`](docs/RUNBOOKS.md),
   [`DEPLOY.md`](DEPLOY.md) — the operator rehearsal record and runbooks.
5. [`TESTNET.md`](TESTNET.md) and [`STATUS.md`](STATUS.md) — what the network is, what works, and
   what does not.

*Research prototype — no value, not audited, amounts public. AI role-play experiment label applies to
the 2026-12-04 launch-candidate package; it is not an audit and no third party signed it.*
