# O-2 packaging rehearsal — raw evidence

This file records what was actually executed for PLAN O-2, where, and with what result. The
operator-facing procedure and hardening rationale live in [`../docs/PACKAGING.md`](../docs/PACKAGING.md);
this is the evidence behind its claims. Nothing in this file was written before the corresponding
run; timings are wall-clock from `date +%s%N` / PowerShell `Stopwatch`, not estimates.

## Environment

| What | Value |
|---|---|
| Host | Windows 11 (`10.0.26300.10075`), 64-bit |
| Linux rehearsal | WSL2, Ubuntu **26.04.1 LTS**, kernel `6.18.58.1-microsoft-standard-WSL2`, systemd **259 (259.5-0ubuntu3.4)**, x86-64, root |
| Linux Python | 3.14.4 (system), install pins runtime deps from `packaging/requirements/runtime.lock` |
| Docker | Docker Desktop 29.8.1, engine 29.8.1, buildx 0.37.1, Linux amd64 containers |
| Base image | `python:3.12.10-slim-bookworm@sha256:fd95fa221297a88e1cf49c55ec1828edd7c5a428187e67b5d1805692d11588db` |
| macOS | none available |

The Linux systemd rehearsal is a real systemd userland (PID 1 is systemd; `systemctl`,
`journalctl`, cgroups all real), but it is **WSL2, not bare metal**, and Ubuntu 26.04, not the
documented 24.04 target. That distinction is stated in `docs/PACKAGING.md` and is the first item
in "what a real multi-platform verification still needs".

## Linux (systemd): measured results

### Install — `deploy/install-node.sh` from a fresh `/tmp/radix-src` checkout

`wsl -d Ubuntu -- bash -lc 'cd /tmp/radix-src && ./deploy/install-node.sh'`

| Step | Result |
|---|---|
| whole script | **21.6 s** (apt packages and wheels already cached on the box; a cold apt/pip would add network time not measured here) |
| service | active, enabled; `MainPID` running as `radix:radix` |
| `/api/status` after install | height 0, genesis tip `f48109e4…`, `wallet.encrypted true`, `wallet.fresh true`, `p2p.identity` present |
| files | `/var/lib/radix` 0700 radix:radix; wallet.keystore/node.key/settings 0600; `/etc/radix/radix-wallet.passphrase` 0600 radix:radix; unit 0644 root:root |

Log: `o2-install-wsl.log`.

### Start under the hardening — `experiments/o2-check-service.sh`

| Check | Result |
|---|---|
| `systemctl is-active` / `is-enabled` | `active` / `enabled` |
| process user/group | `radix radix`, not root |
| `/proc/<pid>/status` | `NoNewPrivs: 1`, `Seccomp: 2`, `Seccomp_filters: 31`, `CapEff: 0000000000000000`, `CapBnd: 0000000000000000` |
| applied properties | `ProtectSystem=strict`, `ProtectHome=yes`, `PrivateTmp=yes`, `PrivateDevices=yes`, `RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX`, `MemoryDenyWriteExecute=yes`, `LockPersonality=yes`, `RestrictNamespaces=yes`, `ProtectProc=invisible`, `ProcSubset=pid`, `UMask=0077`, `LimitNOFILE=65536`, `LimitCORE=0`, `SystemCallFilter` = @system-service set **including `clone3`** |
| `systemd-analyze security` | **Overall exposure level 1.5 ("OK")** |
| `/api/status` | height 0, `send {enabled: true}` (loopback bind), wallet encrypted, `passphrase_source: passphrase_file`, `unattended: false` |
| journal | no refusal, no seccomp kill; the documented W-3 "unattended source" warning is present because a service has no terminal |

Log: `o2-check-service.log`.

### Restart, runtime write, reboot

`experiments/o2-functional.sh`, with the chain advanced to height 2 by
`experiments/o2-advance-chain.sh` (empty blocks through `Chain.mine(allow_empty=True)` with the
service stopped — a fresh node correctly refuses `/api/mine` with "nothing to mine", a
pre-existing product gap recorded in `docs/RUNBOOKS.md` §1).

| Check | Result |
|---|---|
| runtime write under `ProtectSystem=strict` (`settings --set o2_rehearsal=true` through the node's HTTP API) | `saved 1 setting(s)`, `settings.json` created **0600 radix:radix**, CLI wall 0.19 s |
| `systemctl restart` → first successful `/api/status` | **1.368 s** |
| after restart | height 2, same tip, same wallet fingerprint, same `p2p.identity`, `wallet.fresh false` |
| `chain_tool.py check` (as radix) | **0.283 s**, PASS (schema 10, WAL, supply identity and state root hold) |
| `chain_tool.py backup` | **0.315 s**, re-verified copy, sha256 printed |

Log: `o2-functional.log`, `o2-advance-chain.log`.

**Reboot:** after WSL restarted its VM (which cleared `/tmp` but not `/opt` or `/var/lib`), the
enabled unit came back on its own and `/api/status` still showed height 2, the same tip and the
same wallet/node key. Log: `o2-boot-check.log`.

### Upgrade — `deploy/upgrade-node.sh`, v0.1.0 → simulated v0.2.0

The "v0.2.0" is a copy of the tree with `radix_testnet/__init__.py.__version__` bumped to
`0.2.0` (a rehearsal artefact in `/tmp`; the repository was not modified). Script run from the
v0.1.0 tree with `--source /tmp/radix-v2`.

| Step (script's own timestamps) | Time |
|---|---|
| create backup dir | 0.008 s |
| record pre-upgrade `/api/status` | 0.023 s |
| stop unit | 0.097 s |
| `chain_tool.py check` | 0.132 s (… 0.648 s when output read) |
| verified chain snapshot (`chain_tool.py backup`) | 0.648 s |
| full data directory tar | 1.063 s |
| old code copy | 1.074 s |
| new code rsync | 1.373 s |
| new unit + pinned deps | 1.518 s |
| start + verify | 2.932 s |
| **complete** | **5.176 s** reported by the script; **5.191 s** wall by the caller |
| post-upgrade status | version **0.2.0**, height 2, same tip, same wallet, same node key |

Log: `o2-upgrade.log`.

### Failed upgrade + automatic rollback — broken v0.2.1

The "broken" release imports `radix_testnet/node.py` with a `NameError` injected (it can never
serve). First run of this path **found a real bug in the rollback**: after the broken release
tripped `StartLimitBurst`, `systemctl start` of the restored code was refused with "Start request
repeated too quickly", so the automatic rollback failed. Fixed in `deploy/upgrade-node.sh` by
`systemctl reset-failed` before starting the rolled-back unit (and the test suite asserts that
line exists). Detection was also shortened by checking `systemctl is-failed` while waiting for
health instead of always waiting the full 90 s.

**Manual rollback** to a recorded backup was also rehearsed with the current script:
`bash deploy/upgrade-node.sh --rollback /var/backups/radix/<stamp>` took **3.54 s** end to end
(stop 0.02 s, restore data tar 0.05 s, old code 0.07 s, `chain_tool.py check` 1.00 s, start +
verify 1.30 s), returned version 0.2.0, height 2, the same wallet and node key, unit active.
Log: `o2-manual-rollback.log`.

Final measured run of the failing-upgrade path (log `o2-rollback-timing.log`):

| Measure | Result |
|---|---|
| final broken release attempt + detection + rollback | **40.477 s** |
| rollback starts (systemd exhausted 5 restarts) | 36.59 s |
| rollback: stop/move data aside | 36.62 s |
| rollback: old code reinstalled | 36.64 s |
| rollback: `chain_tool.py check` of restored dir | 37.66 s, PASS |
| rollback: start + verified | 38.11 s … 40.48 s |
| final state | version **0.2.0 restored**, height 2, same tip/wallet/node key, unit `active`; failed data kept at `/var/lib/radix.failed-*` |
| failed-upgrade exit code | 1 (non-zero, as required) |

The first (unfixed) run of this path took 96.2 s and ended with the rollback start refused by
systemd; `o2-recover.log` shows the manual recovery used to unstick that state before the fix.
That failed run is kept because it is the evidence for the `reset-failed` fix.

## Docker: measured results

`experiments/o2-docker.ps1`, log `o2-docker.log`.

| Step | Result |
|---|---|
| `docker build .` (base image already pulled) | **11.9 s** with `--no-cache`; warm rebuild 3–5 s |
| `docker build --check .` | `Check complete, no warnings found.` |
| image | `radix-node:o2-v1`, content **56.3 MB** (disk usage 233 MB), `User=radix`, `VOLUME /var/lib/radix`, healthcheck configured |
| `docker run` → healthcheck `healthy` | **5.76 s** (repeat runs 5.52–5.86 s) |
| container user | `USER=radix`; health `healthy`; restart count 0 |
| first run | entrypoint generated `/var/lib/radix/wallet.passphrase`, printed only its path and a "back it up separately" warning; `/api/status` wallet encrypted, height 0 |
| chain advanced in the volume to height 2 | via a one-off `--entrypoint /opt/venv/bin/python` container with the service stopped (same empty-block fixture) |
| restart to healthy | 5.74 s |
| in-container `chain_tool.py check` / `backup` | 0.917 s / 0.946 s (includes `docker exec` overhead); PASS + verified snapshot `pre-upgrade.db` |
| build simulated v0.2.0 image (temp context, version bump) | 4.91 s (cache warm) |
| **container upgrade** (stop/rm v1, run v2 on the same named volume) → healthy | **9.65 s** (healthy at 5.83 s); version 0.2.0, height 2, same wallet/node key |
| **image rollback** (stop/rm v2, run v1 on the same volume) → healthy | **9.7 s** (healthy at 5.87 s); version 0.1.0, height 2, same wallet/node key |
| optional `--read-only --tmpfs /tmp --cap-drop=ALL` run | healthy in **6.38 s**; healthcheck script passed inside it |

Limits recorded rather than hidden: the Docker rehearsal used the same `--backend python`; the
base image was already pulled before the timed build; only amd64 was built/run; the
state-schema rollback path (`chain_tool.py restore` after a migration) was not rehearsed in the
container, only the code rollback (old image, same volume). Docker is not part of the O-1
reproducibility claim.

## Tests

`tests/test_packaging.py` (21 passed, 2 skipped on Windows; **23 passed** on Linux including the
Linux-only gates):

- Windows: `python -m pytest -q tests/test_packaging.py -o addopts=""` → `21 passed, 2 skipped`.
  The skips are `systemd-analyze` (not installed on Windows) and `bash -n` (the `bash` on PATH is
  the WSL relay without a usable `/bin/bash`).
- Linux (WSL, throwaway venv with the pinned runtime plus pytest): the same command plus the
  systemd-verify and bash-syntax tests → `23 passed`.
- `tests/test_no_bom.py` and `tests/test_hygiene.py` also pass unchanged.

The tests include the upgrade data path against a real temporary SQLite data directory:
`chain_tool.py check` → `backup` → corrupt/future-version state → `restore --force` → `check`
with the same height and tip, plus `scripts/upgrade_checks.py` rejecting every dangerous
before/after pair (changed wallet fingerprint, wallet recreated, lost node key, height
regression, different tip at the same height, unencrypted wallet, balance loss, wrong rollback
version/height/tip).

## Findings that changed the deliverables

1. **`StartLimit*` belonged in `[Unit]`.** The old unit had `StartLimitBurst`/`StartLimitIntervalSec`
   in `[Service]`, where systemd ignores them; the new unit puts them in `[Unit]` and a test
   locks that in.
2. **Rollback needed `systemctl reset-failed`.** Found by rehearsing the failed-upgrade path (see
   above); without it the automatic rollback can itself be refused by the start limiter. The
   script now clears the failure state, and `tests/test_packaging.py` asserts it.
3. **The passphrase moved out of the data directory.** The old installer wrote
   `$DATA_DIR/wallet.passphrase`; a tar of the data directory then contained the encrypted
   wallet and its key. The new installer writes `/etc/radix/radix-wallet.passphrase` (0600
   radix:radix) and the unit reads it from there.
4. **The failed-start wait was needlessly long.** `wait_for_http` now detects a unit that
   systemd has moved to `failed` (three consecutive polls) and returns early, which brought the
   broken-release detection from 92.6 s to 36.6 s.
5. **The Docker entrypoint needs to generate the first-run passphrase.** Without it the
   container starts, refuses to unlock a nonexistent wallet, and exits — the node's W-3 refusal
   working as designed but not a usable image. The generated file's path (never its value) is
   printed, and an existing keystore with a missing passphrase is a hard error instead of a new
   key.
6. **Hardening was verified by execution, not assumption.** `MemoryDenyWriteExecute=true`,
   `SystemCallFilter=@system-service clone3`, `ProtectSystem=strict` + `ProcSubset=pid` all run
   the Python node (start, `/api/status`, settings write, restart) with `NoNewPrivs: 1`,
   `Seccomp: 2`, `CapEff: 0`. The Rust backend was not built on the rehearsal host and is
   therefore explicitly **not** covered; the unit stays on `--backend python` and
   `docs/PACKAGING.md` states the re-rehearsal needed before switching it.

## Not rehearsed (and therefore not claimed)

- Bare-metal Ubuntu 24.04 LTS (stock Python 3.12, systemd 255), and arm64.
- The Rust prover/verifier binaries under the hardened unit, and a real tagged spend.
- A published release-to-release upgrade; a real state-schema bump rollback; a p2p protocol
  bump between two nodes.
- Two real machines/peers, DNS seeds, allowlists through a firewall.
- Windows: the release `.exe` install/start/upgrade on a Windows host; code signing.
- macOS: everything; no macOS host exists here and no launchd unit is shipped.
- Docker on a Linux host, arm64 images, and the in-container schema-restore rollback.
- A second person following the documents (the O-5 condition).
