# Packaging and installation: Linux, Docker, Windows, macOS

This is the operator-facing packaging document for PLAN **O-2** (the item's own text is
"Packaging: Windows, macOS, Linux, Docker; hardened systemd unit (`deploy/radix-node.service`).
*Done when:* each platform installs, starts and upgrades"). It is also the place where every
hardening directive in the systemd unit is argued, because a hardening block copied from a
blog post that breaks the node on restart is worse than no hardening at all.

> [!IMPORTANT]
> **Research prototype. No value. No security claim.** The node has no authentication on its
> legacy `/api` surface. The unit and the container bind it to loopback / a published port you
> choose, and the documented deployments do not expose it to the internet. Read
> `DEPLOY.md`, `docs/RPC.md` and `SECURITY.md` before changing any of that.

## Status: what was rehearsed, and what was not

Nothing in this document is marked "verified" by title. Each row says exactly what was run, on
what, and how long it took. The rehearsal scripts and their full logs are in `experiments/`
(`o2-*.sh`, `o2-*.ps1`, `o2-*.log`).

| Platform | Install | Start | Upgrade | Rollback | Label |
|---|---|---|---|---|---|
| **Linux, systemd** (Ubuntu 26.04 LTS under WSL2, systemd 259, kernel 6.18, x86-64) | `deploy/install-node.sh`: **21.6 s** end to end | `systemctl start`; service answers `/api/status`; **1.37 s** restart-to-ready; starts automatically after a VM reboot with the chain intact | `deploy/upgrade-node.sh`: **5.19 s** (v0.1.0 → simulated v0.2.0), same chain/wallet/node key | Failed upgrade detected and rolled back automatically in **40.5 s**; backup and failed data directory retained | **REHEARSED** (WSL2, not bare metal; Ubuntu 26.04, not 24.04; Python backend only) |
| **Docker** (Docker Desktop 29.8.1 on Windows 11, Linux amd64 containers) | `docker build .`: 11.9 s with the base image already pulled; image content 56.3 MB | `docker run`: healthcheck `healthy` in **5.5–6.2 s** | Stop/remove container, run new image on the same named volume: **9.65 s** to `healthy`; same chain/wallet/node key | Run the previous image on the same volume: **9.7 s**; same chain/wallet/node key. (A state-schema rollback needs `chain_tool.py restore`, not rehearsed in the container) | **REHEARSED** (build, run, healthcheck, image upgrade, image rollback, optional read-only rootfs); not a multi-platform image build, and Docker is not part of the O-1 reproducibility claim |
| **Windows** (native service / packaged binary install & upgrade) | — | — | — | — | **UNREHEARSED.** The release workflow builds and smoke-tests `RadixTestnet.exe` on `windows-latest` (`.github/workflows/release.yml`), and the Python CLI runs under the test suite on Windows, but no Windows install/start/upgrade path was executed for this item. What it needs is in "What a real multi-platform verification still needs". |
| **macOS** | — | — | — | — | **UNREHEARSED, and no macOS host exists here at all.** The release workflow builds a native binary on `macos-latest`, but no install/start/upgrade was ever run, and no launchd unit is shipped. Do not infer support from the presence of a CI build. |

The rehearsal host for the Linux row is the machine this was written on: Windows 11, with an
Ubuntu 26.04.1 LTS WSL2 distribution (systemd 259 as PID 1, Python 3.14.4). That is a real
systemd Linux userland, not a simulation — `systemctl` started the unit, `journalctl` holds its
logs, and a VM restart brought it back. It is **not** a bare-metal fresh Ubuntu 24.04 install,
which is the documented target; the installer is written for Ubuntu 24.04+ with Python ≥ 3.12
and was exercised against Python 3.14. The differences that could still bite are called out in
the "still needed" section.

## Files

| Path | What it is |
|---|---|
| `deploy/radix-node.service` | The hardened systemd unit: dedicated user, `StateDirectory=`, `EnvironmentFile=`, the full hardening block. Every directive is argued below. |
| `deploy/radix-node.sysusers` | Declarative definition of the `radix` system user (installed to `/usr/lib/sysusers.d/`). |
| `deploy/radix-node.env.example` | Template for the optional `/etc/radix/radix-node.env` (peer allowlist, seeds, log level). It deliberately has no passphrase in it. |
| `deploy/install-node.sh` | First install on systemd Ubuntu. Refuses to run over an existing install; upgrades go through the upgrade script. |
| `deploy/upgrade-node.sh` | Back up → install new code → restart → verify → automatic rollback on failure. Also `--rollback` for a manual return, and `--list`. |
| `deploy/docker-entrypoint.sh` | Container entrypoint: first-run passphrase generation, node-vs-CLI dispatch, safe defaults. |
| `deploy/docker-healthcheck.py` | The Docker `HEALTHCHECK`: reads `/api/status` and requires a chain, an open encrypted wallet and a loaded node key. Also used as the testable "meaningful healthcheck" unit. |
| `Dockerfile` | Multi-stage, digest-pinned base, non-root (uid 10001), volume for `/var/lib/radix`, real healthcheck. |
| `.dockerignore` | Keeps the 1.6 GB developer checkout out of the build context (only ~10 MB is sent). |
| `scripts/upgrade_checks.py` | The "is this really the same node after the restart?" comparator used by the upgrade script, and unit-testable on its own. |
| `tests/test_packaging.py` | Static + behavioural tests: unit parses and contains every hardening directive, every directive has a reason here, Dockerfile is non-root and healthy-checked, the doc's CLI commands parse against the real parser, the upgrade backup/restore sequence works on a real SQLite data directory. |
| `experiments/o2-*` | The rehearsal scripts and captured logs, including the timings quoted in this document. |

## Linux: install on Ubuntu (the path a stranger follows)

Target: Ubuntu 24.04 LTS or newer, x86-64 or arm64, systemd, root/sudo, outbound network for
packages and the pinned wheels. Nothing else is assumed to be installed.

```bash
sudo apt-get update
sudo apt-get install -y git
git clone https://github.com/xhimnijx/Radix.git
cd Radix
sudo bash ./deploy/install-node.sh
```

The installer is idempotent in the parts that must be (the `radix` user, the data directory),
but it **refuses to run over an existing installation** — see "Upgrade" for that path. The
scripts are documented as `sudo bash ./deploy/...` on purpose: a checkout that lost the
executable bit (for example on a Windows filesystem) still works, and the interpreter is only
whatever `/usr/bin/env bash` resolves to. It:

1. apt-installs `python3`, `python3-venv`, `python3-pip`, `rsync`, `ca-certificates`, `curl`;
2. checks Python ≥ 3.12 (Ubuntu 24.04 ships 3.12; the deployment target is 3.12+);
3. creates the `radix` system user from `deploy/radix-node.sysusers` (no login shell, no home);
4. copies the tree to `/opt/radix`, root-owned and read-only to the service;
5. builds `/opt/radix/.venv` from the exact pins in `packaging/requirements/runtime.lock`
   (`pip==26.2.1`, the same pin as `.github/workflows/release.yml`);
6. creates `/var/lib/radix` (0700 `radix:radix`) and, if there is no wallet yet, a **wallet
   passphrase** at `/etc/radix/radix-wallet.passphrase` (0600 `radix:radix`). It is generated,
   never printed, and deliberately **outside** the data directory: a tar of the data directory
   must not contain both the encrypted wallet and the key that opens it;
7. installs the optional `/etc/radix/radix-node.env` from the example (0640 `root:radix`);
8. installs and enables `radix-node.service`, starts it, and refuses to declare success until
   `/api/status` reports a chain, an encrypted wallet and a node identity.

Measured on the rehearsal machine: **21.6 s** wall clock for the whole script with the apt
packages and the base image/wheels already locally available. A genuinely fresh machine adds
the `apt-get` download time and the wheel downloads; those are network-dependent and were not
measured separately.

Verify it:

```bash
systemctl status radix-node --no-pager
curl -s http://127.0.0.1:8642/api/status | head -c 400
sudo journalctl -u radix-node -n 50 --no-pager
```

The `/api/status` document must contain `"wallet": {"encrypted": true, ...}`,
`"wallet": {"fresh": false, ...}` after the first restart, a `height`, a 64-hex `tip`, and a
`p2p.identity`. `fresh: true` on the very first run is correct; `fresh: true` after a restart
means the wallet was not found and a new one was created — stop and restore.

The node binds `127.0.0.1` only. To use the GUI from another machine, tunnel the port (SSH or a
private VPN), not a firewall forward: `ssh -L 8642:127.0.0.1:8642 operator@node` then open
`http://127.0.0.1:8642/`. See `DEPLOY.md` for the network options and why the spend route is
refused on a non-loopback bind.

Files and permissions after install (measured):

```text
/var/lib/radix                       0700 radix:radix
/var/lib/radix/chain.json           0600 radix:radix   (SQLite database in WAL mode; name historical)
/var/lib/radix/wallet.keystore      0600 radix:radix   (encrypted wallet)
/var/lib/radix/node.key             0600 radix:radix   (p2p identity; secret half)
/var/lib/radix/settings.json        0600 radix:radix   (created on first settings write)
/etc/radix/radix-wallet.passphrase  0600 radix:radix   (BACK THIS UP, SEPARATELY)
/etc/radix/radix-node.env           0640 root:radix
/etc/systemd/system/radix-node.service 0644 root:root
```

**Back up the passphrase separately from the data directory.** The chain/wallet backup does not
contain it by design; losing it loses the wallet. `docs/RUNBOOKS.md` (W-3, R12) has the
operator procedure, and `docs/PACKAGING.md` "Upgrade" shows the backup that the upgrade script
takes.

Operate it:

```bash
sudo systemctl status radix-node
sudo systemctl restart radix-node
sudo journalctl -u radix-node -f
sudo systemctl stop radix-node
```

The unit is enabled (`WantedBy=multi-user.target`), so it comes back after a reboot. That was
rehearsed: after the WSL VM was restarted, `systemctl is-active radix-node` was `active`,
`/api/status` was at height 2, and the wallet fingerprint and node key were the same as before
the reboot.

The same operations through the CLI (run from `/opt/radix`, which is why `cd` comes first; the
installed venv is pinned and needs no activation). These lines are executable examples and are
checked against the real argument parser by `tests/test_packaging.py`:

<!-- cli-commands-checked: every command line in the fenced block below is parsed with
     radix_testnet.cli.build_parser() by tests/test_packaging.py. Changing a command here
     without changing the CLI fails the test suite. -->

```bash
python -m radix_testnet.cli --version
cd /opt/radix
python -m radix_testnet.cli --data-dir /var/lib/radix --backend python status
python -m radix_testnet.cli --data-dir /var/lib/radix --backend python wallet
python -m radix_testnet.cli --data-dir /var/lib/radix --backend python wallet --show
python -m radix_testnet.cli --data-dir /var/lib/radix --backend python settings --set log_level=info
python -m radix_testnet.cli --data-dir /var/lib/radix --backend python node --host 127.0.0.1 --port 8642 --p2p-port 8643 --wallet-passphrase-file /etc/radix/radix-wallet.passphrase
```

Note `--backend python`: this deployment's unit uses the reference prover because the Rust
binaries are an opt-in build (see "What a real multi-platform verification still needs"). The
per-command flag is a top-level option, so it comes **before** the subcommand.

## The hardening block, directive by directive

The unit's hardening is not decorative. Each line below states what it does for **this** node,
why the node still works under it, and — where relevant — what was measured. Do not add a
directive here without adding its row; `tests/test_packaging.py` fails if a directive in the
unit has no row here.

| Directive | Why it is set, and why this node is safe under it |
|---|---|
| `User=radix` / `Group=radix` | A dedicated unprivileged system account from `deploy/radix-node.sysusers`; the service owns the data directory and nothing else. It cannot log in (`/usr/sbin/nologin`), has no home, and cannot write `/opt/radix`. **Measured:** process runs as `radix:radix`, not root. |
| `NoNewPrivileges=true` | Setuid/setgid binaries cannot elevate the process. The node needs no privileges at all: it binds 8642/8643 (unprivileged) and writes only its data directory. **Measured:** `/proc/<pid>/status` shows `NoNewPrivs: 1`; `CapEff: 0`. |
| `CapabilityBoundingSet=` / `AmbientCapabilities=` | Empty sets: zero capabilities in the process. Binding a high port needs none, and the node never uses `CAP_NET_ADMIN`, `CAP_DAC_OVERRIDE`, etc. **Measured:** `CapEff: 0000000000000000`, `CapBnd: 0000000000000000`. |
| `UMask=0077` | Files the node creates are private to the service user. The chain, wallet keystore, node key and settings are secrets or private state; group/other read must never be the default. **Measured:** `settings.json` written through the running node under hardening came out `0600 radix:radix`. |
| `StateDirectory=radix` / `StateDirectoryMode=0700` | systemd creates and owns `/var/lib/radix` (mode 0700), and makes it the writable exception under `ProtectSystem=strict`. This is *the* directory the node writes; the installer also creates it, so the unit works whether or not it is started by hand. **Measured:** `drwx------ radix radix /var/lib/radix`. |
| `ReadWritePaths=/var/lib/radix` | Restates the one writable path explicitly (belt and braces with `StateDirectory=`) so an operator reading the unit can see the whole write surface at a glance. |
| `EnvironmentFile=-/etc/radix/radix-node.env` | Optional peer allowlist/seeds/log level. The `-` prefix means a default install without the file starts. The wallet passphrase is **not** here: environment variables are readable in `/proc/<pid>/environ` and `systemctl show`. |
| `PrivateTmp=true` | A private `/tmp` and `/var/tmp`: temp files the Python runtime or SQLite might create are invisible to other users, and temp-symlink attacks against the node are pointless. The node creates no persistent temp state that must be shared. |
| `PrivateDevices=true` | A private `/dev` with only `null`, `zero`, `full`, `random`, `urandom`, `tty`. The node needs randomness for keys and nothing else; it never touches a block device. |
| `ProtectSystem=strict` | Everything except `/var/lib/radix` is read-only: `/opt/radix`, `/etc/radix`, `/usr`, `/boot`. A bug that tries to rewrite its own code or config fails instead of succeeding quietly. The interpreter's attempt to write `__pycache__` under `/opt/radix` fails silently and is harmless; the service still starts and serves. **Measured:** unit active, and a runtime settings write (which is a real file write) succeeded while `/opt/radix` stayed read-only. |
| `ProtectHome=true` | `/home`, `/root` and `/run/user` are inaccessible; the service user has no home data and the node has no reason to read a person's home directory. |
| `ProtectKernelTunables=true` | The node cannot alter `/proc/sys` or `/sys`; it never needs to. |
| `ProtectKernelModules=true` | The node cannot load/unload kernel modules; it loads no modules. |
| `ProtectKernelLogs=true` | The node cannot read `dmesg`/kernel logs; those can leak other processes' addresses and secrets, and the node does not use them. |
| `ProtectControlGroups=true` | The node cannot change its or others' cgroup configuration; it does not manage cgroups. |
| `ProtectClock=true` | The node cannot set the system clock; it only reads time. |
| `ProtectHostname=true` | The node cannot change the host name; it does not. |
| `ProtectProc=invisible` / `ProcSubset=pid` | The node sees only its own processes in `/proc` (it needs `/proc/self` for the Python runtime); other users' arguments/file descriptors are not its business. Measured: starts and serves with `/proc` restricted; Python's `os`/`sqlite` paths do not read other processes. |
| `RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX` | TCP/IP for HTTP and p2p, `AF_UNIX` for libc's resolver/NSS sockets. No `AF_PACKET` (raw sockets), no `AF_NETLINK`, no `AF_VSOCK`: the node never needs them. Peer connections over TCP and DNS resolution work in this rehearsal (loopback HTTP + libc functions). |
| `RestrictNamespaces=true` | The node cannot create namespaces; it uses threads and sockets, never `unshare`. |
| `RestrictRealtime=true` | The node cannot take realtime scheduling; it has no latency-critical realtime thread. |
| `RestrictSUIDSGID=true` | The node cannot create setuid/setgid files; it writes only plain data files. |
| `LockPersonality=true` | The node cannot switch ABI personality (`READ_IMPLIES_EXEC`, 32-bit emulation). Python/OpenSSL/SQLite never set a personality; this closes the classic W^X bypass. **Measured:** active process serves normally. |
| `MemoryDenyWriteExecute=true` | Any writable-and-executable memory mapping is refused. CPython, OpenSSL and SQLite only create file-backed executable mappings (libraries, which are not writable); the reference prover is pure Python. **Measured:** the node starts, creates its wallet, answers `/api/status`, writes settings, and restarts under this. **Not rehearsed:** the optional Rust prover binaries; they are normal ELF executables that need `execve` (allowed) and no W+X data pages, but the Rust build was not produced on the rehearsal host, so the unit keeps `--backend python` and an operator who enables Rust must re-run the restart check (`docs/PACKAGING.md` "What a real multi-platform verification still needs"). |
| `SystemCallArchitectures=native` | Only native-architecture syscalls; the node loads no foreign-ABI code. |
| `SystemCallFilter=@system-service clone3` | An allowlist from systemd's `@system-service` set: process/thread creation, file I/O, sockets, futex, epoll, `getrandom`, `clock_*`, signals. Everything else (mount, ptrace, bpf, kexec, keyctl, io_uring) is refused, and an attempt kills the process. `clone3` is named explicitly because Python 3.12+ creates threads with it and older `@system-service` sets do not always include it; without it a Python node dies at startup on some systemd versions. **Measured:** `Seccomp: 2`, `Seccomp_filters: 31`, and `SystemCallFilter` shows the expected allowlist including `clone3`. |
| `LimitNOFILE=65536` | A stated, finite ceiling. The node's own limits are far below it (64 inbound peer connections, HTTP threads, a few SQLite handles), but leaving the value unset means "whatever the login default was" and a busy peer set could hit it unpredictably. 65536 is generous headroom, not an unbounded/unset value. |
| `LimitCORE=0` | No core dumps. A core of this process can contain the decrypted wallet and the node's private key; a crash is diagnosable from the journal, a dumped secret is not. |
| `restart` policy (`Restart=on-failure`, `RestartSec=5`, `StartLimitBurst=5`, `StartLimitIntervalSec=120`) | A crash restarts in 5 s, but five starts in two minutes stop the loop instead of hammering a broken release. `StartLimit*` are in `[Unit]` because systemd ignores them in `[Service]` (the old unit had them in the wrong section). **Measured:** the deliberately broken release looped 5 times in ~23 s, then systemd stopped it, which is what the upgrade script's failure detector sees. |
| `TimeoutStopSec=30` | A stop waits up to 30 s for the process to exit before SIGKILL. The node has no long write transaction at shutdown (one SQLite transaction per save), so 30 s is ample and prevents a hung umount. |

`systemd-analyze security radix-node.service` reports **exposure level 1.5 ("OK")** on the
rehearsal machine, with `NoNewPrivs: 1`, `Seccomp: 2`, `CapEff: 0` in `/proc/<pid>/status`. The
remaining deductions are things a portable node cannot avoid (it must have a network, it must
read its own files, it is not in a container). That score is evidence the unit is doing what it
says; it is not a security proof for a prototype with no RPC authentication.

**What this hardening does not do:** it does not authenticate RPC clients (`/api` has none),
it does not stop a local user in the `radix` group from reading the data directory, it does not
protect the passphrase file from root, and it does not firewall the machine. Those are
A-1/network/O-3 concerns, not unit directives.

## Upgrade: back up, install, restart, verify, roll back

The upgrade path is deliberately a script rather than a list of commands in a README, because
"each platform installs, starts and **upgrades**" is the clause that gets skipped. From the new
release's checkout:

```bash
cd Radix
git fetch --tags
git checkout v0.2.0              # the release you are moving TO
sudo bash ./deploy/upgrade-node.sh    # sources the current directory; or --source DIR
```

`deploy/upgrade-node.sh` performs, and prints a timestamped line for each step:

1. records `/api/status` (height, tip, wallet fingerprint, node key, version, balance) to
   `status-before.json`;
2. stops the unit;
3. runs `scripts/chain_tool.py check` — a corrupt data directory is refused before anything is
   replaced (and the old node is restarted unchanged);
4. makes a **verified SQLite snapshot** with `scripts/chain_tool.py backup` (the tool refuses a
   corrupt source and re-verifies the copy by loading it);
5. also archives the whole data directory (`data.tgz`: wallet keystore, node key, logs) and a
   copy of the old code tree (`code/`) under `/var/backups/radix/<timestamp>/`;
6. rsyncs the new code, installs the new unit and the pinned runtime dependencies, reloads
   systemd, starts the unit;
7. waits for `/api/status` and compares it to step 1 with `scripts/upgrade_checks.py`: same
   wallet fingerprint, `wallet.fresh` false, same node identity, height not lower, same tip if
   the height is unchanged, old version allowed to change (it is an upgrade);
8. on any failure, does the rollback automatically (see below), unless `--no-rollback` was given.

Measured on the rehearsal host against a real data directory (height 2, 69,632-byte SQLite
state database):

| Step | Time |
|---|---|
| pre-upgrade status capture | 0.02 s |
| stop | 0.10 s |
| `chain_tool.py check` | 0.13–0.65 s (first run includes interpreter start) |
| verified chain snapshot (`chain_tool.py backup`) | 0.49–0.65 s |
| full data-directory tar | 0.01 s (small test chain) |
| old code copy | 0.30 s |
| new code install (rsync) | 0.15 s |
| new unit + pinned dependencies | 1.41 s |
| start → serving, verification passed | 2.24 s |
| **whole successful upgrade** | **5.19 s** |

The same script on a deliberately broken release (a new package version with a `NameError` at
import, i.e. it can never serve) took **40.5 s**, of which ~36.6 s was systemd exhausting its
five restart attempts before the upgrade script's failure detector fired; the automatic
rollback then took **3.9 s** (stop, move the failed data directory aside — never delete it,
restore the tar, reinstall the old code and unit, `chain_tool.py check`, start, and
`upgrade_checks.py --mode rollback`). Final state: the previous version active, the same wallet
fingerprint, node identity, height and tip. The failed data directory is kept at
`/var/lib/radix.failed-<timestamp>`.

Manual rollback to a recorded backup (for a failure noticed later, or `--no-rollback`):

```bash
sudo bash ./deploy/upgrade-node.sh --list
sudo bash ./deploy/upgrade-node.sh --rollback /var/backups/radix/20261203T014633Z
```

The manual `--rollback` path was rehearsed on the same host against a recorded backup:
**3.54 s** end to end (stop, restore the data tar, reinstall the old code, `chain_tool.py check`,
start, and the `--mode rollback` verification), returning the recorded version, height, tip,
wallet fingerprint and node identity with the unit active.

**A schema bump is not just a code swap.** Since D13/state schema 9+ the on-disk state is
forward-only: old code refuses a newer database by name, and the wallet format has its own
version. `upgrade-node.sh` always restores both the chain snapshot and the full data directory,
so the rollback returns to the pre-upgrade schema as well. That is why the backup step is not
optional. `docs/RUNBOOKS.md` §4a has the compatibility-surface rule (p2p protocol, block
format, state version, genesis); if the p2p protocol version moves, every node must be upgraded
together and a rollback is a network event, not one machine's event.

## Docker

Build and run:

```bash
docker build -t radix-node:0.1.0 .
docker run -d --name radix-node \
    -p 127.0.0.1:8642:8642 \
    -v radix-data:/var/lib/radix \
    radix-node:0.1.0
```

The image: multi-stage; the final stage is the pinned `python:3.12.10-slim-bookworm` manifest
(`@sha256:fd95fa22...`) plus a venv built **only** from `packaging/requirements/runtime.lock`,
the application source, and an unprivileged user `radix` (uid 10001). It contains no compiler,
no pip cache, no tests, no Rust prover and no repository docs. Measured: **11.9 s** no-cache
build with the base image already pulled (image content 56.3 MB; the base-image pull is extra),
`docker build --check .` → "Check complete, no warnings found."

The first `docker run` generates the wallet passphrase at `/var/lib/radix/wallet.passphrase`,
prints its path and a warning to the container logs, and never prints the passphrase itself.
Back it up **separately** from the data volume (`docker cp <container>:/var/lib/radix/wallet.passphrase .`)
or mount your own file at `RADIX_WALLET_PASSPHRASE_FILE=/run/secrets/...`. If a wallet keystore
exists but no passphrase is found, the entrypoint refuses to start (rather than generating a new
passphrase that cannot open the existing wallet).

The healthcheck is `deploy/docker-healthcheck.py`: it GETs `/api/status` in the container and
requires an integer `height`, a 64-hex `tip`, a non-empty `wallet.fingerprint`,
`wallet.encrypted: true`, a non-empty `p2p.identity`, and a known `backend`. A container that is
listening but has no chain, a locked wallet or no node key reports **unhealthy**; a fresh
single-machine node with no peers and a zero balance is **healthy** (absence of peers is not
unhealthiness). Measured: `healthy` in 5.5–6.2 s including the first-run wallet.

The container's default bind is `0.0.0.0` so a published port reaches it. That is exactly the
A-2 condition that disables the unauthenticated `/api/send` route inside the container; remote
spending uses the authenticated `/rpc/v1` surface (`docs/RPC.md`). Publishing the port on host
`127.0.0.1` (as above) is deliberate; publish `0.0.0.0` only if you understand that the node
has no legacy-API authentication. Optional hardening that was rehearsed:

```bash
docker run -d --name radix-node --read-only --tmpfs /tmp --cap-drop=ALL \
    -p 127.0.0.1:8642:8642 -v radix-data:/var/lib/radix radix-node:0.1.0
```

The node writes only `/var/lib/radix`, so a read-only rootfs works; it was `healthy` in 6.38 s
and the healthcheck script passed inside it. (`--tmpfs /tmp` is still needed for anything that
uses `/tmp`; the node's own runtime does not.)

Docker upgrade and rollback were rehearsed as the mechanically different steps they are:

- **upgrade:** build/pull the new image, `docker stop` and `docker rm` the old container (the
  named volume survives), run the new image with the same volume. Measured **9.65 s** from
  stop to `healthy`; chain (height 2), wallet fingerprint and node key all preserved.
- **rollback:** stop/remove the new container, run the **previous image tag** with the same
  volume. Measured **9.7 s** to `healthy`; same chain/wallet/node key. This is the Docker
  equivalent of a code rollback. If the new image migrated the state schema, the old image will
  refuse the newer database (by name, as designed); restoring the `chain_tool.py` snapshot is
  then required. That snapshot was made and verified inside the container (check 0.9 s, backup
  1.0 s including `docker exec` overhead), but the schema-restore-and-rollback path itself was
  not rehearsed in the container — it is the same `chain_tool.py restore` exercised on the
  systemd deployment in this document, with a different mount point.

## Windows

**Status: UNREHEARSED for the install/start/upgrade requirement.** Be exact about what exists:

- `.github/workflows/release.yml` builds `RadixTestnet.exe` on a native `windows-latest` runner
  with PyInstaller, hashes it, and smoke-tests it by starting it with `--no-browser --port 8666
  --data-dir %RUNNER_TEMP%\radix` and reading `/api/status`. That is a CI build+start check of
  the artefact, not an install/upgrade rehearsal on a user machine.
- The Python CLI itself runs on Windows (the test suite and this repository's own rehearsal
  work exercised it), and `store.default_data_dir()` is `%LOCALAPPDATA%\RadixTestnet`.
- There is no Windows service unit, scheduled-task installer, or MSI in this change. A Windows
  service cannot simply point `sc.exe create` at the PyInstaller executable: the exe is a
  console application, not a Windows service binary.

What "Windows installs, starts and upgrades" still needs, and what it must test: a clean
Windows 11/Server VM, a signed or deliberately unsigned release `.exe`, first-run data
directory creation, start via the documented mechanism (foreground or a scheduled task), a
restart with the same data directory, and an upgrade = replace the `.exe` while keeping
`%LOCALAPPDATA%\RadixTestnet` (and a rollback = put the previous `.exe` back, with the wallet
keystore and chain untouched). Until that exists on a Windows host, this item's Windows column
is UNREHEARSED.

## macOS

**Status: UNREHEARSED. There is no macOS host here at all, and no launchd unit is shipped.**
`.github/workflows/release.yml` does build a native macOS binary on `macos-latest` (PyInstaller
cannot cross-compile), but a CI artefact is not an install/start/upgrade rehearsal, and this
document does not imply otherwise.

What macOS support needs: a macOS runner or VM; a launchd plist (or a documented foreground
install) with its own argv and environment contract; the Gatekeeper/quarantine step for an
unsigned or ad-hoc-signed binary; first-run data directory under `~/Library/Application
Support` (or an explicit `--data-dir`); restart and upgrade rehearsal (replace the binary,
keep the data directory); and a rollback. The systemd unit in this change is Linux-only.

## What a real multi-platform verification still needs

This is the honest gap list for O-2's done-when. Each line is a test that was **not** run here
and would be needed to say "every platform installs, starts and upgrades":

1. **Bare-metal Ubuntu 24.04 LTS** (the documented target) with its stock Python 3.12 and
   systemd 255 — the rehearsal used Ubuntu 26.04/Python 3.14/systemd 259 under WSL2. The
   installer's only version check is "Python ≥ 3.12"; the hardening directives used here all
   predate systemd 255, but the `@system-service` syscall set differs by version, which is why
   `clone3` is explicitly allowed. A clean 24.04 VM, ideally with a cold apt cache, should be
   the first gate. Also repeat on arm64 (`RestrictAddressFamilies`, syscall numbers and the
   pinned cryptography wheel are the variables).
2. **The Rust backend under the unit.** The unit pins `--backend python` deliberately. To claim
   the hardening is safe for the Rust prover, build `proof_rust` on the target, switch the unit
   to `--backend rust`, and re-run start/restart/upgrade plus a real spend. `MemoryDenyWriteExecute`
   should be safe for native ELF code (it forbids writable-executable mappings, not `execve`),
   but "should" is not a rehearsal.
3. **A real release-to-release upgrade.** The upgrade rehearsal used a simulated v0.2.0 (version
   string bumped) and a deliberately broken v0.2.1; no published earlier release exists to
   upgrade *from*. A real upgrade must also exercise a **state-schema bump** and its mandatory
   snapshot rollback, and a **p2p protocol bump** with two nodes upgraded together.
4. **Two real machines / peers.** The rehearsal is a single node: no peer allowlist, no DNS
   seeds, no firewall between the nodes. The unit's `EnvironmentFile=` and
   `RestrictAddressFamilies` claim to support TCP peers; that claim needs a two-node rehearsal
   (`RADIX_P2P_ALLOWED_KEYS`, allowlisted handshake accepted, stranger refused).
5. **Windows:** the list above — a Windows VM, the release `.exe`, an install mechanism
   (foreground or scheduled task), restart, `.exe` upgrade and rollback with the data directory
   kept. Code signing is a separate open item.
6. **macOS:** a macOS runner/VM, a launchd (or documented foreground) install, restart, upgrade
   and rollback. Nothing in this change claims macOS support beyond the existing native
   PyInstaller build in CI.
7. **Docker on a Linux host and on arm64.** The replay used Docker Desktop on Windows with
   Linux amd64 containers. The image is multi-arch by digest but was only built/run on amd64.
   A schema-bump rollback inside Docker needs the `chain_tool.py restore` path rehearsed there.
8. **A second person.** The `O-5` runbook condition ("rehearsed by someone who did not write
   it") is not met by these self-run rehearsals; a stranger following this document is the
   test that catches assumptions the author cannot see.

## Tests

`tests/test_packaging.py` (part of the normal test suite) is the drift gate for this document:

- **Unit:** parses; `[Unit]/[Service]/[Install]` present; the required hardening directives are
  present with the expected values; no `MemoryDenyWriteExecute=false`; `StartLimit*` are in
  `[Unit]`; `ExecStart` is the real CLI invocation and is parsed by the real argument parser; a
  dedicated non-root `User=` is set; `StateDirectory=`, `EnvironmentFile=` and `LimitNOFILE=`
  are stated. On Linux with `systemd-analyze` available it also runs `systemd-analyze verify`
  against a copy of the unit (with the `ExecStart` path substituted for `/bin/true`, so a
  checkout on a machine without `/opt/radix` does not produce a false failure).
- **Every directive has a reason:** every hardening directive parsed out of the unit must appear
  as a row in the table above with a non-empty reason, so a copied-in directive cannot pass
  review without an argument.
- **Dockerfile:** at least two stages; the base image is tag+digest pinned; the final stage runs
  as a non-root user; a `HEALTHCHECK` exists and points at a script; a `VOLUME` for
  `/var/lib/radix` exists; the entrypoint is the node; the healthcheck's `evaluate()` is tested
  against healthy and unhealthy status documents (a listening-but-empty node fails).
- **This document does not drift:** the fenced command block marked
  `<!-- cli-commands-checked -->` is parsed line by line with the real
  `radix_testnet.cli.build_parser()`, so a documented command whose subcommand or flag does not
  exist is a test failure.
- **Upgrade data path:** against a real (temporary) data directory, `scripts/chain_tool.py
  backup` → restore reproduces the same height/tip/state, a corrupt/tampered directory is
  refused, and `scripts/upgrade_checks.py` accepts a correct before/after pair while rejecting
  a changed wallet fingerprint, a lost node key, a decreased height, a changed tip at the same
  height, and (in rollback mode) a version that did not return.

Run just these tests with:

```bash
python -m pytest -q tests/test_packaging.py -o addopts=""
```

## Reproducing the rehearsal

The exact commands are in `experiments/`:

| Script | What it does |
|---|---|
| `experiments/o2-check-service.sh` | inspect the running unit: active/enabled, process user, `/proc` confinement, applied properties, file modes, `/api/status`, journal tail, `systemd-analyze security` |
| `experiments/o2-functional.sh` | runtime write under `ProtectSystem=strict`, timed restart with chain/wallet/node-key preservation, `chain_tool` check+backup timings, security score |
| `experiments/o2-upgrade.sh` | install → simulated v0.2.0 → broken v0.2.1 → automatic rollback, verifying chain/wallet/node key each time |
| `experiments/o2-rollback-timing.sh` | times the failed-upgrade detection and rollback path on its own |
| `experiments/o2-docker.ps1` | the whole Docker sequence: run/health, chain fixture, in-container `chain_tool`, build v2, container upgrade, image rollback, read-only rootfs |
| `experiments/o2-*.log` | captured output of the runs above, including the numbers quoted in this document |

## Troubleshooting

| Symptom | Cause and fix |
|---|---|
| `radix-node.service: Failed at step EXEC spawning …: No such file or directory` | `/opt/radix/.venv/bin/python` missing: the install did not finish or `/opt/radix` was moved. Re-run `sudo bash ./deploy/install-node.sh` on a clean install, or use the upgrade script's rollback/backup. |
| Unit starts, `journalctl` shows `a wallet passphrase is required …, but there is no terminal` | `/etc/radix/radix-wallet.passphrase` is missing or not readable by `radix`. Restore the passphrase file (0600, `radix:radix`); do not create a new wallet. |
| `wallet.keystore … could not be unlocked` | Wrong passphrase, or the passphrase file does not belong to this keystore. Restore both from the backup pair; the keystore is never rewritten on a failed unlock. |
| Upgrade says `the data directory does NOT validate` | `chain_tool.py check` refused it; the old node was restarted unchanged. Restore from a verified backup (`docs/RUNBOOKS.md` R5) before trying again. |
| Rollback reports `AUTOMATIC ROLLBACK FAILED` | The backup and `radix.failed-*` directory are intact; nothing was deleted. Follow the manual steps in the failure message and `docs/RUNBOOKS.md` R5, then investigate with `chain_tool.py check` and the journal. |
| `Start request repeated too quickly` after a failed release | The unit's start limit tripped. `upgrade-node.sh` clears it with `systemctl reset-failed` before starting the rolled-back code; if doing it by hand, run `sudo systemctl reset-failed radix-node` first. |
| Docker container `unhealthy`, logs show wallet errors | Passphrase file missing from the volume, or the volume is not writable by uid 10001. Restore/mount the passphrase file, or `sudo chown -R 10001:10001` a bind mount. |
| `docker run` exits 78 | The entrypoint refused: either `RADIX_WALLET_PASSPHRASE_FILE` points at a missing file, or a wallet keystore exists with no passphrase. Read the printed error; it says which. |
