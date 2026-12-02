# Reproducible builds, SBOM and signed releases (PLAN.md O-1)

This document is the operator's and reviewer's guide to the release-engineering
work for **O-1**: reproducible builds, signed releases, SBOM, dependency
pinning and dependency audit.

Status in one paragraph: the native build is **byte-for-byte reproducible on one
machine and across build directories** when driven by `packaging/build.py`; the
same property is expected across machines with the same pinned toolchain, but it
has not yet been observed on a second physical machine - the
`reproducible-build` workflow exists to prove it on two independent GitHub
runners. The remaining blockers are listed honestly in
[§2](#2-what-still-blocks-cross-machine-byte-identity). The SBOM is CycloneDX
1.5, generated from the lock files and gated in CI against staleness. All
dependencies are now exactly pinned. `pip-audit` found one advisory, in a
test-only dependency, and the pin was upgraded past it. Release signing is
implemented as workflow steps that require an operator-supplied GPG key, or
Sigstore keyless signing for a public repository; **no signing key is generated,
invented or committed by this change**.

---

## 1. What the build guarantees, and how

The canonical build entry point is:

```console
python packaging/build.py                  # binary for this OS + wheel + hashes
python packaging/build.py --only binary
python packaging/build.py --only wheel
```

`packaging/build.py` exists to make the build *environment* part of the source
tree. Concretely it:

| source of drift | how it is removed |
| --- | --- |
| build clock | `SOURCE_DATE_EPOCH` is always set. Releases set it to the tagged commit's timestamp (`git log -1 --format=%ct`); local builds use a fixed constant, 1980-01-01T00:00:00Z. |
| PyInstaller PE header | The PE `TimeDateStamp` is patched by PyInstaller from `SOURCE_DATE_EPOCH`. A second copy of the timestamp inside `.rdata` and the PE checksum follow it. Without the variable the bytes change (measured, see [§3](#3-measured-evidence)). |
| wheel ZIP timestamps | setuptools/pip honour `SOURCE_DATE_EPOCH`; every wheel entry gets the same fixed timestamp. |
| hash randomisation | `PYTHONHASHSEED=0`. |
| timezone / locale | `TZ=UTC`, `LC_ALL=C`, `LANG=C`. |
| ambient module paths | `PYTHONPATH`, `PYTHONHOME` and `PYTHONSTARTUP` are removed from the child environment. |
| stale build state | `--clean`, `--noconfirm`, and `dist/`+`build/` are deleted before every build. |
| stale bytecode | `PYTHONDONTWRITEBYTECODE=1`; PyInstaller compiles from source and never stores `.pyc` mtimes. |
| tool version drift | before building, the installed packages are compared with `packaging/requirements/build.lock` (and, for the binary, `runtime.lock`). A mismatch is a hard build failure, not a warning. |
| sdist compilation drift | CI installs with `--only-binary=:all:`, so `cryptography`/`cffi` come from the platform wheel rather than a local compiler. |

The same driver writes `dist/SHA256SUMS` and `dist/build-manifest.json`. The
manifest records the exact environment (CPython patch version, PyInstaller,
hooks-contrib, setuptools, pip, platform, `SOURCE_DATE_EPOCH`) and every
artefact's size and SHA-256, so a hash mismatch can be attributed without
archaeology.

The acceptance test is executable:

```console
python scripts/check_reproducibility.py --wheel --snapshot
```

It builds the binary twice from separate clean directories, builds it a third
time from a copy of the tree at a different absolute path, optionally builds the
wheel every time, compares the SHA-256 digests and exits non-zero on any
mismatch. It also hashes the source tree before and after the measurement; if a
file changes mid-run the result is reported as invalid rather than as a false
mismatch. `--snapshot` freezes the source first, which is required when several
agents share the working tree; CI runs it without `--snapshot` because a CI
checkout is immutable for the duration of the job.

```text
[repro] binary: 3 build(s) -> MATCH
[repro] wheel:  3 build(s) -> MATCH
```

## 2. What still blocks cross-machine byte identity

Nothing in this section is hidden by a test: each item is either handled, or
listed with the fix that is still required. "Same platform" below means same
OS, same CPU architecture and same CPython patch version.

| # | blocker | status |
| --- | --- | --- |
| 1 | **Different OS/architecture.** A Windows PE binary and a Linux ELF binary are different artefacts by construction. PyInstaller cannot cross-compile. | Not fixable, and not a bug. Each platform's release artefact is reproducible on that platform; compare hashes only within a platform. |
| 2 | **CPython patch version.** The executable embeds the interpreter and its stdlib bytecode. 3.12.9 and 3.12.10 are different inputs. | Handled by pinning `3.12.10` in `release.yml`, `reproducible-build.yml` and this doc. Rebuilding with another patch version will produce different bytes - by definition. CI uses `actions/setup-python`, which installs that exact patch from `actions/python-versions`. |
| 3 | **PyInstaller version.** The compiled bootloader is shipped inside the PyInstaller wheel and is copied into every executable. | Pinned: `pyinstaller==6.22.3`, `pyinstaller-hooks-contrib==2026.10` in `packaging/requirements/build.lock`; `build.py` refuses to build against anything else. |
| 4 | **Installed dependency versions.** A different `cryptography`, `cffi` or `segno` changes the files PyInstaller archives. | Pinned in `packaging/requirements/runtime.lock`; `build.py` checks the installed versions. |
| 5 | **Dependencies compiled locally from an sdist.** A compiler/OpenSSL/Rust version on the build machine would silently change the wheel contents. | CI installs with `--only-binary=:all:`, so a missing platform wheel fails the build instead of silently compiling one. |
| 6 | **Absolute build paths embedded in the artefact.** The classic blocker: `co_filename`s, generated files or caches containing `$PWD`. | *Measured*: the Windows binary built from `C:\Radix` and from a copy at a different absolute temp path were byte-identical (PyInstaller 6.22.3). The reproducibility script keeps the different-path run as a regression test. |
| 7 | **File mtimes, locale ordering, `TZ`.** If any of these leaked in, two builds seconds apart would differ. | Removed by the build driver; measured: two builds with and without a ~40 s gap are identical when the driver is used. |
| 8 | **macOS code signing.** PyInstaller ad-hoc signs the macOS binary (`codesign_identity=None`). Whether ad-hoc signatures are deterministic has not been measured on this machine (Windows only), and a Developer ID signature plus notarisation definitely changes the bytes because it adds a timestamp and Apple identifiers. | **Open.** The two-runner workflow deliberately excludes macOS. Treat the macOS artefact as "reproducible modulo signing" until measured. Operator must supply an Apple Developer ID certificate for a trusted, notarised build (`codesign` + `notarytool`); that signature cannot be made byte-identical and is normally verified instead. |
| 9 | **Windows Authenticode.** The `.exe` is currently unsigned (SmartScreen warns). An Authenticode signature embeds a signing time and certificate chain, so the signed file is not byte-identical to the unsigned one. | **Open, operator-supplied.** Signing is possible with a code-signing certificate; verification (`signtool verify`) replaces hash equality for the signed artefact. Not implemented because no certificate is available. |
| 10 | **Android APK.** Gradle's debug keystore is generated per machine, and the Gradle/AGP versions are not pinned in a lock file. | **Open / out of scope.** The APK is explicitly excluded from the O-1 claim. Release signing needs an operator keystore; then the APK is signed (and can be verified) rather than rebuilt byte-identically. |
| 11 | **GitHub-hosted runner image drift.** Even with a fixed toolchain, a changed runner image could in principle change what `setup-python` installs. | Detected, not prevented: the `reproducible-build` workflow builds the same commit on two fresh runners weekly and on every tag. A difference is a failed check. Long-term fix is self-hosted, image-pinned runners. |
| 12 | **Second physical machine.** This session had access to one machine. The same-machine and different-path measurements are real; the across-machine claim rests on the CI workflow, which has not been run yet (no network push was possible from this session). | **Unproven until `reproducible-build` runs green.** That is stated plainly instead of being claimed. |

The honest summary: two builds on this machine, at the same or different
absolute paths, are identical. Producing identical bytes from *two different
machines* additionally requires the exact same CPython patch, the exact pinned
tools and wheels, and the same OS/architecture; the CI workflow is the test that
proves it (and will fail loudly when any of those inputs drifts). Cross-OS
equality is not a goal.

## 3. Measured evidence

Measurement environment: Windows 11 (10.0.26300), CPython 3.12.10, PyInstaller
6.22.3, hooks-contrib 2026.10, setuptools 84.2.1, pip 26.2.1,
`SOURCE_DATE_EPOCH=315532800`.

### 3.1 Positive result - the bundled build is deterministic

`python scripts/check_reproducibility.py --snapshot --wheel`:

```text
[repro] mode: frozen snapshot C:\Users\...\radix-repro-yylmyge_\source
[repro] source tree: 86 files, sha256 a32123273f31a123789d92e9816fcef6d7ddea8dfb9cd385e6699d91a6f3f071
[repro] binary: 3 build(s) -> MATCH
  5e2fa1d64be0999805d2af6d0783e1da3922d2b58c5406cf8dbfcc2be632cd8d    16501305 bytes  in-place run 1
  5e2fa1d64be0999805d2af6d0783e1da3922d2b58c5406cf8dbfcc2be632cd8d    16501305 bytes  in-place run 2
  5e2fa1d64be0999805d2af6d0783e1da3922d2b58c5406cf8dbfcc2be632cd8d    16501305 bytes  different absolute path (C:\Users\...\different-path-tree)
[repro] wheel: 3 build(s) -> MATCH
  7f9d37fa110114e255a13a99975ea566476baf3b136a67cd3919efa021778c97      135609 bytes  in-place run 1
  7f9d37fa110114e255a13a99975ea566476baf3b136a67cd3919efa021778c97      135609 bytes  in-place run 2
  7f9d37fa110114e255a13a99975ea566476baf3b136a67cd3919efa021778c97      135609 bytes  different absolute path (C:\Users\...\different-path-tree)
[repro] RESULT: reproducible - every artefact built twice (including from a different absolute path) is byte-identical
```

Exit code 0. As an independent cross-check, `python packaging/build.py` (the
normal one-shot entry point, run separately) produced the same binary hash
`5e2fa1d6…` and wheel hash `7f9d37fa…`, so the reproducibility script is not
measuring itself.

Notes:

- The source snapshot was 86 files / sha256 `a3212327…`. `--snapshot` was used
  because this working tree is shared with other agents; the script hashes the
  source before and after and **refuses to report a result if a file changed
  mid-run**. That guard fired during development (the first invocation reported
  `source tree changed during the measurement`), which is how a shared tree
  should fail. CI runs the same script without `--snapshot` on an immutable
  checkout.
- The binary is 16,501,305 bytes and the wheel 135,609 bytes in this environment;
  sizes are listed so a rebuild can be compared even before hashing. A rebuild
  of the same source snapshot in the same pinned environment must produce the
  hashes above; a rebuild of a *different* commit will not, and the source
  snapshot hash is printed for exactly that reason.
- The wheel is pure Python and cross-platform (`py3-none-any`); the binary is
  platform-specific (Windows PE in this measurement).
- Excluding the timestamp/checksum, PyInstaller's output does not depend on the
  absolute build directory: the "different absolute path" run is a deliberate
  regression check for embedded build paths.

### 3.2 Negative control - why the driver is required

Two builds of the same tree with `SOURCE_DATE_EPOCH` unset (otherwise identical):

```text
RadixTestnet.exe  16,497,529 bytes  sha256 2581B326210E91E8D72F4A98935CC49CE55F06E7A58544CB1A0BB3567A72CAB3
RadixTestnet.exe  16,497,529 bytes  sha256 0C1B87C18256C43F1DA09CAD796F777C9FE8ABA6419024FEB49E2E7736EEE44F
```

Only **three byte positions** differ, and they are all consequences of the
build clock:

| offset | field | value without fixed epoch |
| --- | --- | --- |
| 272 | PE `TimeDateStamp` | 1796182333 vs 1796182373 |
| 352 | PE `CheckSum` | 16525948 vs 16526028 (checksum of the timestamped file) |
| 278548 | second `TimeDateStamp` copy in `.rdata` | same timestamp pair |

With `SOURCE_DATE_EPOCH` fixed, all three are identical. In other words
PyInstaller 6.22.3 is otherwise deterministic; the wrapper is what removes the
clock.

## 4. Dependency pinning

Every dependency set is now exactly pinned - ranges are not allowed in a release
input:

| file | contents | purpose |
| --- | --- | --- |
| `pyproject.toml` `[project].dependencies` | `cryptography==50.0.2`, `segno==1.6.6` | declared runtime dependencies (was `segno>=1.6`, now pinned) |
| `packaging/requirements/runtime.lock` | runtime closure: `cffi==2.1.1`, `cryptography==50.0.2`, `pycparser==2.22`, `segno==1.6.6` | what ships in the binary/wheel; checked by `build.py` |
| `packaging/requirements/build.lock` | `altgraph==0.17.5`, `packaging==24.2`, `pefile==2024.8.26` (Windows), `pyinstaller==6.22.3`, `pyinstaller-hooks-contrib==2026.10`, `pywin32-ctypes==0.2.3` (Windows), `setuptools==84.2.1` | build toolchain; checked by `build.py` before every build |
| `packaging/requirements/test.lock` | `colorama`, `execnet`, `iniconfig`, `packaging`, `pluggy`, `Pygments==2.20.0`, `pytest==9.1.1`, `pytest-xdist==3.8.0` | test toolchain; CI installs it so a gate cannot change under a tag |
| `pyproject.toml` `[build-system].requires` | `setuptools==84.2.1` | wheel metadata generation |
| `pyproject.toml` `[project.optional-dependencies].test` | `pytest==9.1.1`, `pytest-xdist==3.8.0` | direct test dependencies |

Conventions:

- Platform-only packages carry environment markers (`; sys_platform == "win32"`)
  so one lock file works on Windows, macOS and Linux.
- `# requires: ...` comments in the lock files encode the dependency edges. The
  SBOM generator uses them to build the dependency graph without resolving the
  index, and rejects an edge that points at a package not pinned in the same
  file.
- `python packaging/build.py` fails when the installed versions drift from
  `build.lock`/`runtime.lock`; `python scripts/generate_sbom.py --check` fails
  when `pyproject.toml` and the lock files disagree.

To update a dependency: edit the pin in the appropriate lock (and in
`pyproject.toml` for a direct dependency), install it, then regenerate the SBOM
(`python scripts/generate_sbom.py`), run the audit (§6) and re-run the
reproducibility check (§3). CI will fail until all four are consistent.

## 5. SBOM

- **File:** `sbom/radix-core-0.1.0.cdx.json`
- **Format:** CycloneDX 1.5 JSON - the format consumed by `pip-audit`,
  Dependency-Track, `trivy`, OSV-Scanner and most other scanners. The committed
  document has been validated against the official CycloneDX 1.5 JSON schema.
- **Source of truth:** the lock files, not the developer's environment. A
  global interpreter shared with unrelated tools cannot pollute it.
- **Contents:** 19 components - 4 runtime (`scope: required`), 7 build and 8
  test (`scope: excluded`, tagged with `radix:dependency-group`), each with a
  `pkg:pypi/<name>@<version>` purl and environment markers where applicable. A
  `dependencies` section records the graph. No file hashes are included: the
  locked distribution versions are the identity, and the SBOM is regenerated
  from the same lock files the release installs.
- **Determinism:** components and keys are sorted; `metadata.timestamp` is
  pinned to `1980-01-01T00:00:00Z` instead of "now"; the `serialNumber` is a
  UUIDv5 derived from the document content. Regenerating an unchanged SBOM
  produces byte-identical output, so staleness is a byte comparison rather than
  a fuzzy timestamp check.

### Staleness detection

```console
python scripts/generate_sbom.py           # regenerate after changing a pin
python scripts/generate_sbom.py --check   # what CI and the release preflight run
```

`--check` fails when:

1. the committed SBOM no longer matches the lock files (a pin, a dependency or a
   `# requires:` edge changed);
2. `pyproject.toml` declares a pin that the matching lock does not have, or the
   versions disagree;
3. the SBOM file is missing.

The check is a CI job (`sbom` in `.github/workflows/ci.yml`) and a release
preflight gate (`preflight` in `.github/workflows/release.yml`), so an SBOM that
nobody regenerates breaks the build instead of silently ageing.

## 6. Dependency audit

Tool: `pip-audit==2.10.1` (OSV/PyPI advisory database), run against the lock
files - i.e. against what a release ships and what the gate uses, not against
whatever is installed on the runner.

```console
python -m pip install "pip-audit==2.10.1"
for lock in runtime build test; do
  python -m pip_audit -r "packaging/requirements/${lock}.lock" --desc on
done
```

Result at the time of writing:

| lock | packages audited | known-vulnerable packages | advisories |
| --- | --- | --- | --- |
| `runtime.lock` | 4 | 0 | none |
| `build.lock` | 6 | 0 | none |
| `test.lock` | 8 | 0 after fix (1 before) | `PYSEC-2026-2987` (see below) |

`pip-audit 2.10.1` reports 6 packages for `build.lock` even though the file pins 7:
it leaves `setuptools` out of its audit resolution. That is a gap in the tool,
not in the lock - `setuptools==84.2.1` remains pinned and is checked by
`packaging/build.py`.

`PYSEC-2026-2987` (`CVE-2026-4539`, `GHSA-5239-wwwm-4pmq`): Pygments before
2.20.0 - ReDoS due to an inefficient regular expression for GUID matching in
`AdlLexer` (`pygments/lexers/archetype.py`); local access required, availability
impact only (CVSS 3.1 `AV:L/AC:L/PR:L/UI:N/S:U/C:N/I:N/A:L`). It reached this
project only through `pytest`'s terminal highlighting, not through the shipped
runtime. It was **fixed** by pinning `Pygments==2.20.0` in `test.lock`; the
re-audit reports no known vulnerabilities in all three locks.

The `audit` CI job (and the release `preflight`) run the same command and fail on
any advisory, including ones without a fix: there is no suppression list. If a
future advisory has no fix version, the release must either accept a documented,
reviewed ignore entry in the workflow or unpin/upgrade - the default is red.

Limitations: an audit is only as good as the advisory database at run time, and
`pip-audit` resolves the dependency graph from the index, so the audit job needs
network access. It is a release gate, not a guarantee.

## 7. Signed releases

No key was invented, generated or committed for this item: a signing key is an
operator secret and must be supplied by the operator, backed up and rotated
according to the project's key policy. What is implemented is the machinery that
consumes such a key, plus the exact procedure.

### What is signed

`publish` lays out every release asset, writes a single `SHA256SUMS` manifest and
verifies it (`sha256sum -c`). The `sign` job then signs **`SHA256SUMS` and each
artefact** (binaries, APK, wheel, SBOM, build manifests), attaches the
signatures to the GitHub Release, and **verifies a signature before uploading
it**. A signature of `SHA256SUMS` authenticates every hash in the manifest; the
per-artefact signatures let someone who downloads a single file verify it
without trusting the manifest.

### Option A - operator-supplied GPG key (recommended for private infrastructure)

What the operator must supply:

| item | where |
| --- | --- |
| ASCII-armoured private signing key | repository secret `RELEASE_GPG_PRIVATE_KEY` |
| fingerprint of that key | repository variable `RELEASE_GPG_KEY_ID` |
| published public key + fingerprint | `SECURITY.md`/release notes (operator's job; not automated) |

Create the key offline (or on an air-gapped machine) and keep an offline backup;
never commit it:

```console
gpg --full-generate-key            # ed25519, no expiry or a documented expiry
gpg --list-keys --fingerprint      # note the 40-hex fingerprint
gpg --armor --export-secret-keys <FINGERPRINT> > release-signing-key.asc
gh secret set RELEASE_GPG_PRIVATE_KEY < release-signing-key.asc
gh variable set RELEASE_GPG_KEY_ID --body <FINGERPRINT>
shred -u release-signing-key.asc   # do not leave the export on disk
```

The workflow then runs, per file:

```console
gpg --batch --yes --local-user "$GPG_KEY_ID" --armor --detach-sign --output "$file.asc" "$file"
gpg --verify assets/SHA256SUMS.asc assets/SHA256SUMS
gh release upload "$TAG" assets/*.asc --clobber
```

Verification by a user:

```console
gpg --import radix-release-key.asc          # published by the operator
gpg --verify SHA256SUMS.asc SHA256SUMS
sha256sum -c SHA256SUMS                     # Linux; macOS: shasum -a 256 -c
```

If `RELEASE_GPG_PRIVATE_KEY` is set but `RELEASE_GPG_KEY_ID` is not, the job
fails with an explicit error rather than signing with an ambiguous key.

### Option B - Sigstore keyless (public repository)

For a public repository, set the repository variable `COSIGN_KEYLESS=true`. The
workflow uses GitHub Actions OIDC identity and cosign; there is no long-lived
private key to leak. Signing writes to the public Rekor transparency log, so only
opt in if that is acceptable. The workflow signs each asset and verifies
`SHA256SUMS` via:

```console
cosign verify-blob \
  --bundle SHA256SUMS.bundle \
  --certificate-identity-regexp 'https://github.com/<owner>/<repo>/.github/workflows/release.yml@.+' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  SHA256SUMS
cosign verify-blob --bundle RadixTestnet-linux.bundle \
  --certificate-identity-regexp '...' --certificate-oidc-issuer '...' RadixTestnet-linux
```

### If neither is configured

The release is created **unsigned** and the `sign` job writes an explicit notice
to the workflow summary and the release notes say so. This is deliberate: a
release pipeline that silently succeeds while signing nothing trains users to
ignore signatures. It is a visible state, not a failure, because the repository
owner may not have a key yet.

### Platform signing still owed by the operator

Signing `SHA256SUMS` authenticates the bytes; it does not make an OS trust the
binary. The following need operator-controlled certificates and are **not**
implemented here:

- **Windows Authenticode** for `RadixTestnet-windows-x64.exe`: `signtool sign`
  with a code-signing certificate (EV or OV). Users should verify with
  `signtool verify /pa <file>`.
- **macOS Developer ID + notarisation** for `RadixTestnet-macos`: `codesign
  --sign "Developer ID Application: ..."` and `xcrun notarytool submit`, then
  staple. This changes the bytes, so macOS reproducibility is hash equality of
  the unsigned build plus signature validation of the released one.
- **Android release keystore** for the APK: `apksigner sign --ks ...`. Until
  then the APK is debug-signed with a per-machine key and is not reproducible
  (see §2 item 10).

### Key handling rules

- The key never exists in the repository, in an artefact, or in logs; CI reads
  it from a secret into a temporary `GNUPGHOME` with mode 700.
- Signature upload happens only after on-runner verification succeeds.
- On rotation, publish the new public key *before* signing with it and keep old
  signatures verifiable; document revocation in `SECURITY.md`.

## 8. CI wiring

| workflow | job | what it enforces |
| --- | --- | --- |
| `ci.yml` | `python` matrix | existing tests, now installs pinned `test.lock` |
| `ci.yml` | `sbom` | `generate_sbom.py --check` - SBOM and pyproject/lock consistency (stdlib only, no install) |
| `ci.yml` | `audit` | `pip-audit` on all three lock files; fails on any advisory |
| `ci.yml` | `reproducible` | `check_reproducibility.py --wheel` - two in-place builds plus one from a different path |
| `release.yml` | `preflight` | SBOM check + audit before anything is built |
| `release.yml` | `build` / `wheel` | pinned Python patch + pip + toolchain, `SOURCE_DATE_EPOCH` from the commit, `packaging/build.py`, smoke test, hashes and manifest uploaded |
| `release.yml` | `publish` | combined `SHA256SUMS` over every asset, verified, SBOM attached, release created |
| `release.yml` | `sign` | GPG or Sigstore per operator configuration; notice when unsigned |
| `reproducible-build.yml` | `build` + `compare` | same commit built twice on two independent runners of the same OS, hashes compared; weekly and on tags |

Release checklist:

1. `python scripts/generate_sbom.py --check`
2. `python -m pytest -q -m "not slow"`
3. `python scripts/check_reproducibility.py --wheel` (on a stable tree)
4. `python -m pip_audit -r packaging/requirements/runtime.lock -r packaging/requirements/build.lock -r packaging/requirements/test.lock`
5. Run the `reproducible-build` workflow for the tag and require the compare
   jobs to pass before announcing the release.
6. Confirm `sign` really attached `.asc`/`.bundle` files - or that the release is
   intentionally unsigned.

## 9. Known gaps and follow-ups

- Cross-machine identity is implemented and gated but not *observed* yet: run
  `.github/workflows/reproducible-build.yml` and record the first green run.
- macOS binary reproducibility is unmeasured; ad-hoc signing determinism needs a
  Mac. Consider `--codesign-identity` with a stable identity plus hash
  verification of the unsigned intermediate.
- Android APK is not reproducible (debug keystore, unpinned Gradle). A release
  keystore and a Gradle wrapper lock (`gradle --write-verification-metadata`)
  are needed for O-2/O-8.
- Add `--require-hashes` wheel hash pinning for runtime/build/test dependencies
  (needs a per-platform hash lock generated from PyPI metadata) for supply-chain
  integrity beyond exact versions.
- CI actions are pinned by major version (`actions/checkout@v4`); pinning by
  commit SHA is the next supply-chain hardening step.
- An SBOM per release asset with file hashes (CycloneDX `hashes`) would let the
  SBOM itself authenticate the binaries; today the SBOM authenticates the
  dependency inventory and `SHA256SUMS` authenticates the binaries.
