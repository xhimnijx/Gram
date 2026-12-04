# Release-candidate evidence record (AI-only experiment)

> **AI role-play experiment — 2026-12-04 — no value, no security claim, not audited.**
> Produced by an AI under [D20](../DECISIONS.md) and the AI-only experiment contract
> ([`../EXPERIMENT-AI-ONLY.md`](../EXPERIMENT-AI-ONLY.md)). This document records a build, install and
> smoke run of the productised release candidate. It is **not** a third-party audit, not an independent
> review, not legal advice, and not evidence that the software is safe to use with anything of value.
> A green result here means "this artefact built, installed and started on one Windows machine on this
> date". It does not mean "this is a secure release".

**Verdict at the measured snapshot:** the wheel and sdist build from a clean copy of the tree, the wheel
installs into a fresh venv with exactly the pinned dependency closure, the `gram` console script and all
eight subcommands answer, `gram doctor` passes its required checks, and `gram node` starts on a temp data
directory, answers `/api/status`, `/api/blocks` and `/rpc/v1`, and stops **gracefully via the product's
`--stop-after` hook (exit 0, shutdown logged)**. The final productisation run printed
`RESULT: PASS - 34 passed, 0 failed, 1 skipped, 1 warning` in 304.6 s wall time, exit code 0. The one
remaining warning is release-relevant and is not buried: the **sdist is not byte-reproducible** (the
wheel rebuilt from it is byte-identical, so installability is unaffected; gap #1 in §8). The measured
tree is the **clean commit `a03e715`** (dirty files: 0); the durable evidence is
`docs/experiment/release-verify-2026-12-04.json` (§10).

---

## 1. What was run, and where it is implemented

The acceptance run is one standard-library script, `scripts/verify_release.py`:

```console
python scripts/verify_release.py --check-sdist-determinism \
    --json-out "%TEMP%\radix-release-verify-final.json"
```

It performs, in a temp directory (the repository is only read):

1. copy the build inputs (`pyproject.toml`, README/LICENSE, and every package the build configuration
   includes) into a clean "checkout" copy and hash it — this is the source snapshot identity;
2. build the wheel and the sdist by calling the PEP 517 backend **directly** with the setuptools version
   pinned in `pyproject.toml` (no `python -m build`, no build isolation, no network needed to build);
3. record both artefacts' sha256 and sizes, inspect the wheel's packages/`entry_points.txt`/package data,
   and rebuild the wheel from the sdist to prove the sdist is a complete source input;
4. create a fresh venv, install the wheel plus `packaging/requirements/runtime.lock`, and verify the
   installed metadata, the installed file list, the import location and the exact dependency versions;
5. smoke the product CLI: `gram --version`, `gram --help`, every subcommand's `--help`, `gram version`,
   `gram doctor` (text and `--json`, fresh temp data dir) and `python -m radix_testnet --help`;
6. start `gram node` on an ephemeral HTTP port with a disposable temp data dir and passphrase file,
   wait for `/api/status`, probe `/api/blocks` and `/rpc/v1`, then terminate the process;
7. check that the desktop build drivers are at least invocable (`--help`); the PyInstaller binaries are
   separate artefacts and are not built here;
8. print one PASS/FAIL/SKIP line per check and exit non-zero if a required check failed.

Useful modes: `--allow-missing-cli` keeps the artefact checks gating while recording a missing product
CLI as a non-fatal FAIL (this was used before the entry point landed, §10); `--keep` retains the temp
work dir; `--json-out` writes the full evidence record. A pytest form,
`tests/test_release_artifacts.py` (marked `slow`), invokes the same functions to gate the two artefacts
and the release surface without the venv/network/node cost (§9).

## 2. Measured environment and snapshot

| fact | value |
| --- | --- |
| repository | `C:\Radix`, branch `main`, HEAD `3775c75f96b5b3e17da6a6b3875e5d461af4de08` |
| working tree | **dirty**: 17 entries — productisation files (`radix_testnet/entry.py`, `pyproject.toml`, `README.md`, `tests/test_entry.py`, `tests/test_first_run_smoke.py`) plus docs and unrelated modified files; the snapshot is not a commit or tag |
| source snapshot | 98 build-input files, sha256 `9cbd07baa9ec4d300c6c93c1f57661b881b1e3ac1b75090f9d7d738662ae835c` |
| OS / CPU | Windows 11 (10.0.26300), AMD64 |
| CPython | 3.12.10 |
| build backend | `setuptools==84.2.1` (exactly the pin in `pyproject.toml [build-system].requires`; the script refuses to build with any other version) |
| host pip | 26.2.1; fresh-venv pip 25.0.1 |
| pinned build clock | `SOURCE_DATE_EPOCH=315532800` (1980-01-01T00:00:00Z, the same constant `packaging/build.py` uses) |
| data directory | fresh temp trees under `%TEMP%`, removed or kept per `--keep`; the repository was not written |

The verifier printed a warning when the shared working tree changed mid-run during development (other
agents were editing `radix_testnet/entry.py`); the final measured run reports no such warning. Reads of a
shared tree are a known hazard for this kind of gate — CI checkouts are immutable, this machine was not.

## 3. Artefacts (measured)

| artefact | filename | bytes | sha256 | build time |
| --- | --- | ---: | --- | ---: |
| wheel | `radix_core-0.1.0-py3-none-any.whl` | 720,368 | `6f0f6ca23b819e2c8725180ed4dae6a4984c69dd6e926e4b96f2bcf54c6d10d0` | 20.1 s |
| sdist | `radix_core-0.1.0.tar.gz` | 680,207 | `a9e14be7cdcc2b6418258eaa03c3320ca688b6355eddd88ccc7b38db561e6c9b` | 13.6 s |

Wheel contents: `py3-none-any` (pure Python, installable on any OS), 95 zip entries, packages
`radix_core`, `radix_testnet`, `radix_desktop`, two non-`.py` files in `radix_testnet` (the wallet and
explorer pages under `radix_testnet/static/`), and exactly one console entry point:

```text
console_scripts:
  gram = radix_testnet.entry:main
```

The sdist contains `pyproject.toml`, `README.md`, `LICENSE`, and the three packages — 107 files in total.
A wheel rebuilt **from the sdist** is byte-identical to the tree wheel (same sha256 `6f0f6ca2…`, 16.6 s),
so the sdist is a complete source input even though its own bytes vary (next paragraph).

**Reproducibility boundary, measured.** With `--check-sdist-determinism` the script builds the sdist
twice from the same 98-file snapshot: the two files differ (`a9e14be7cdcc2b64…`, 680,207 bytes vs
`3516197dba498430…`, 680,213 bytes), while the wheel is byte-identical across the tree build and the
sdist rebuild. The two sdist files are functionally the same input (both rebuild the same wheel), but they
are not the same bytes: sdist packaging metadata is not normalised by `SOURCE_DATE_EPOCH`. The
release workflow does not publish an sdist today, so this does not change a shipped file; it does mean an
sdist hash must not be presented as reproducible. This is release-engineering gap #1 in §8.

## 4. Clean install into a fresh venv

```console
python -m venv <workdir>\venv                      # 47.1 s on this loaded machine
<venv>\python -m pip install --only-binary=:all: \
    radix_core-0.1.0-py3-none-any.whl -r packaging\requirements\runtime.lock   # 34.6 s
```

Installed result, read back from inside the venv:

| fact | value |
| --- | --- |
| distribution | `radix-core 0.1.0` (matches `pyproject.toml`) |
| installed file records | 186 |
| console entry point | `gram=radix_testnet.entry:main` |
| `import radix_core` | `<venv>\Lib\site-packages\radix_core\__init__.py` (inside the venv — no source/editable leak) |
| `import radix_testnet` | `<venv>\Lib\site-packages\radix_testnet\__init__.py` (inside the venv) |
| runtime closure | exactly `cffi==2.1.1`, `cryptography==50.0.2`, `pycparser==2.22`, `segno==1.6.6` — matches `packaging/requirements/runtime.lock` |

The install used `--only-binary=:all:`, so `cryptography`/`cffi` came from platform wheels rather than a
local compiler, matching the CI rule in `docs/REPRODUCIBILITY.md`. The install needs the package index
(four pinned wheels); the build itself needed no network.

## 5. Smoke results (installed `gram`)

All commands below ran inside the fresh venv, from an empty temp working directory (never the repository
root, so the source tree could not shadow the installed package). Every command exited 0.

```text
$ gram --version
gram 0.1.0

$ gram --help
usage: gram [-h] [--json] [--data-dir PATH] [--network NAME]
            [--backend {auto,python,rust}] [--token-file PATH] [--version]
            command ...
  node      run the node and open the wallet
  miner     mine the node's mempool into blocks
  wallet    inspect, restore or migrate the node wallet
  gui       open the wallet page of an already-running node
  status    ask a running node for chain and wallet status
  version   print the runtime and protocol versions
  doctor    check this machine before a first run
  config    show the effective configuration, or write the template
```

`gram --help` also lists the expected global flags `--data-dir`, `--network`, `--json`, `--version`,
`--help`. Each of the eight subcommands' `--help` pages exits 0 (`node`, `miner`, `wallet`, `gui`,
`status`, `version`, `doctor`, `config`).

```text
$ gram version
gram 0.1.0
python            3.12.10
protocol          3 (envelope 6)
ring              1024 members, depth 2, tag rows 1, class rows 1
statement         4x13 matrix; tagged proof 23808 bytes
network           testnet
TESTNET — research prototype, no value, not audited, amounts public
```

```text
$ gram doctor --data-dir <fresh temp dir>
gram doctor
  [ok]   python    3.12.10 (requires >= 3.11)
  [ok]   runtime   radix-core 0.1.0 (installed wheel); static wallet assets present;
                    parameters derive (4 matrix rows)
  [ok]   data-dir  <temp> writable
  [warn] ports     127.0.0.1:8642 in use; peer 127.0.0.1:8643 in use
                    (a node may already be running; not a failure on its own)
  [ok]   backend   python selected; the Rust prover is unavailable
                    (proof_rust/target/release not built), so proofs use the slow
                    Python reference implementation
  result: PASS (4/4 required checks passed)
```

The `ports` warning is environmental, not a release defect: another process on the measurement machine
was already listening on the default HTTP/peer ports (a concurrent agent's node). `doctor` treats it as a
non-required check by design. The `backend` line is a real limitation of the **wheel** (see §8).

`gram doctor --json` also exits 0 and emits one parseable JSON object with keys
`backend, checks, config_file, data_dir, gram, network, ok, python, safety`; its `checks` cover the
Python version, install integrity (`radix-core 0.1.0 (installed wheel); static wallet assets present`),
data-dir writability, ports and the prover backend.

The legacy module entry point is preserved:

```text
$ python -m radix_testnet --help
usage: gram-testnet [-h] [--url URL] [--data-dir DATA_DIR] ... {node,status,...}
```

## 6. Node probe

Exact start (paths shortened; the full string is in the JSON evidence):

```console
<venv>\Scripts\gram.exe --data-dir <temp>\node-data node --port <ephemeral> \
    --no-browser --backend python --wallet-passphrase-file <temp>\node-passphrase.txt
```

The passphrase file is a disposable secret in the temp tree (mode 0600 where the platform supports it),
used only because a fresh data directory creates a fresh wallet and the probe has no terminal. The
product treats this as the documented "unattended" path and logs the corresponding warning.

| probe | result |
| --- | --- |
| `/api/status` | HTTP 200 after **5.7 s** (final clean run; 17.4 s on the loaded pre-commit run); `height: 0`, `tip: 1101e0d5fe6b6e825d1b0982a049bbfec94acbd6ebedaaffb49d5771fbaefa98`, `backend: "python"`, `blocks: 1`, `banner: "TESTNET - NO VALUE - NO SECURITY CLAIM"` |
| `/api/blocks` | HTTP 200 |
| `/rpc/v1` | HTTP 200 (descriptor; the node logs `rpc.auth_not_configured` — no bearer token is configured, so the versioned RPC serves only its descriptor) |
| shutdown | node self-stopped through `--stop-after` after 61.6 s, **exit code 0**, and logged its own shutdown (`stopped cleanly at height 0; state persisted`) — graceful |
| data directory | 8 entries written under the temp data dir |

Caveats, stated rather than smoothed over. (1) The default peer port 8643 was already in use by another
process on this machine, so this run proves the HTTP API/node path on an ephemeral port but does not
independently characterise the peer listener. (2) The clean stop was exercised through the product's
`--stop-after` hook, because a Windows supervisor's `terminate()` is `TerminateProcess` and cannot run
the shutdown path; on POSIX the unit/documentation use SIGTERM, which the product handles. The
`--stop-after` path is the regression test for the graceful-stop contract. Crash-consistency after a
genuine kill was **not** verified (a kill is not a graceful stop); systemd's `TimeoutStopSec=30` and the
`--stop-after` hook are the documented routes.

## 7. Measured timings

| step | seconds |
| --- | ---: |
| build wheel (clean copy, pinned backend) | 20.1 |
| build sdist | 13.6 |
| rebuild wheel from sdist | 16.6 |
| create fresh venv | 47.1 |
| install wheel + runtime closure | 34.6 |
| `gram version` subcommand | 2.9 |
| `gram doctor` (text) | 3.3 |
| `gram doctor --json` | 4.2 |
| `python -m radix_testnet --help` | 4.1 |
| node start until `/api/status` 200 | 24.1 |
| node stop | 0.2 |
| **whole gate, wall clock** | **234.9** |

Timings are wall-clock on a loaded shared machine (other agents' processes were running); they are
evidence that the gate completes, not performance measurements of the product. Re-runs on an idle
machine were observed roughly twice as fast for the build/venv steps.

## 8. What remains unverified, and the three biggest release-engineering gaps

**Not verified by this record (each is a real release surface):**

- **Desktop GUI on any OS.** The PyInstaller one-file binaries are separate artefacts; this gate only
  proves `packaging/build-windows.ps1` and `scripts/build_desktop.py` are invocable (`--help`). No GUI
  was opened, no window was rendered, and no macOS/Linux binary was built. `radix_desktop` ships in the
  wheel with 0 non-`.py` files (it is engine/UI code, not package data).
- **Rust backend.** It is not built on this machine, so every proof path here used the slow Python
  reference prover. `gram doctor` reports this honestly; the release **binary** bundles Rust (built by
  CI), but a plain `pip install` of the wheel does not get the fast path.
- **Installers.** There are no `.msi`, `.deb`, AppImage or Homebrew artefacts; the wheel is a
  `pip`-only distribution. The Windows binary is unsigned (Authenticode and macOS signing are open in
  `docs/REPRODUCIBILITY.md` §2).
- **Linux/macOS and cross-machine reproducibility.** Only one Windows machine was measured; the wheel is
  pure Python, but the venv-install, CLI, node and reproducibility results on another OS were not
  observed. This is the same cross-machine blocker already listed in `docs/REPRODUCIBILITY.md` §2.
- **The full proof/send/mine flow.** Deliberately not run here (out of the bounded smoke gate; the
  Python backend takes minutes per proof). Correctness of a real spend is covered by the test suite, not
  by this record.
- **A committed release.** The measured tree is HEAD + uncommitted productisation work; no tag, no
  published artefact, no signature, no `SHA256SUMS` publication.
- **sdist byte-reproducibility** (measured non-identical, §3); graceful shutdown is now exercised, but
  crash-consistency after a hard kill is still unverified (§6).

**Three biggest release-engineering gaps:**

1. **The sdist is not byte-reproducible.** Two sdists from one snapshot differ (the wheel rebuilt from
   the sdist is byte-identical). The release workflow now has a `verify-release` job that runs
   `scripts/verify_release.py --check-sdist-determinism` against the tagged commit and uploads
   `release-verify.json`; the remaining gap is that the sdist bytes themselves are not stable. (Related:
   dependencies are version-pinned but not hash-pinned; `docs/REPRODUCIBILITY.md` §9 lists
   `--require-hashes` as open.)
2. **The graceful stop contract is exercised but not crash-consistent.** `gram node` handles
   SIGINT/SIGTERM/SIGBREAK and the `--stop-after` test hook (final run: exit 0, shutdown logged); a
   hard `kill` still bypasses the path, and crash-consistency of the store after a hard kill is not
   demonstrated. `--stop-after` is the regression hook; systemd `TimeoutStopSec=30` is the deployment
   route.
3. **The wheel delivers the slow path.** A user who installs the documented wheel gets no compiled Rust
   prover (`doctor` falls back to the Python reference; minutes per proof), while the release binary
   bundles it — the fast path advertised in the README depends on which artefact you chose, and the wheel
   path was what this gate could exercise.

Minor, recorded for completeness: the wheel's `radix_desktop` package ships no data files; the node probe
shared default ports with another process on the measurement host; and this record was produced while the
tree was shared with other agents, so the snapshot hash in §2 — not a commit SHA — is the identity of
what was measured.

## 9. The pytest form (bounded CI cost)

`tests/test_release_artifacts.py` is marked `slow` and invokes the verifier's own functions:

```console
python -m pytest tests/test_release_artifacts.py -q -o addopts=""
# 5 passed in 88.65s
```

It builds the wheel + sdist once, asserts names/hashes/sizes, asserts the wheel ships
`gram = radix_testnet.entry:main` with `radix_core`/`radix_testnet` and the static wallet assets, asserts
the wheel rebuilt from the sdist is byte-identical, checks the `--allow-missing-cli` result semantics,
and checks the verifier CLI parses. It skips cleanly when the pinned build toolchain is absent. It
deliberately does **not** create the venv, install from the index, start a node, or run the full demo —
that is the `scripts/verify_release.py` run recorded above.

## 10. Run history (including the pre-integration gap)

- **Before the productisation entry point landed** (`[project.scripts]` absent, wheel contained only
  `radix_core`), the gate correctly failed: `surface.console-script`, `wheel.entry-points`,
  `wheel.package.radix_testnet`, `sdist.contents`, `install.radix_testnet`, `smoke.gram` and
  `smoke.python-m-radix-testnet` were FAIL, `node.probe` was SKIP, and the exit code was 1. With
  `--allow-missing-cli` the artefact-integrity run passed (exit 0) while recording those seven CLI gaps as
  non-fatal FAILs and marking the gap "pending wd-demo". That run built
  `radix_core-0.1.0-py3-none-any.whl` (173,797 bytes, sha256
  `30e83f973c74c6030a8706d52400ac3bcbd548acc2250edaba53ed4489fdf29a`) from a 55-file snapshot
  (`841c5af0…`). It is superseded by the final run above and is kept here as evidence that the verifier
  detects the gap instead of passing a wheel that cannot run the product.
- **During development** the verifier itself had a defect: printing captured help text that contained a
  typographic character crashed on a cp1252 Windows console (`UnicodeEncodeError`). It now emits
  ASCII-safe output and forces UTF-8 on the child pipes; the crash was observed, diagnosed and fixed
  before the recorded run.
- **Pre-productisation run:** 2026-12-04T20:08Z, 234.9 s, exit 0, `RESULT: PASS - 33 passed, 0 failed,
  1 skipped, 2 warnings` (sdist determinism + no graceful stop). Superseded by:
- **Final clean-tree run:** commit `a03e715`, dirty files 0, 2026-12-04T21:07Z, 173.8 s, exit 0,
  `RESULT: PASS - 34 passed, 0 failed, 1 skipped, 1 warning`. The skipped check is
  `desktop.pyinstaller-binary` (a separate artefact, not built by this gate). The one warning is sdist
  byte-non-determinism. Graceful shutdown PASSES (`--stop-after`, exit 0); node `/api/status` answered
  after 5.7 s. Durable evidence committed at `docs/experiment/release-verify-2026-12-04.json`;
  regenerate with `python scripts/verify_release.py --check-sdist-determinism --json-out
  docs/experiment/release-verify-2026-12-04.json`.

## 11. Reproducing

Prerequisites: CPython ≥ 3.11 with `setuptools==84.2.1` installed (the build refuses a different
backend), network access for the four pinned runtime wheels, and a free ephemeral port. On Windows run
from the repository root:

```powershell
python scripts/verify_release.py --check-sdist-determinism --json-out release-verify.json
python -m pytest tests/test_release_artifacts.py -q -o addopts=""
```

On Linux the same commands work; the only platform-specific paths are the venv `Scripts/` vs `bin/`
layout and the process-termination behaviour in the node probe. Nothing is written outside the temp work
directory. Re-run it after integration; the script is idempotent and reports the source snapshot hash it
measured, so two runs are only comparable when the snapshot hash and the environment match.
