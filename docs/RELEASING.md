# Releases: versioning, cadence, gates, artefacts and support

**Item:** O-10. **Status:** published. **Date:** 2026-12-03.

This document is the release policy for the **Gram** research prototype. It is written against what
the repository actually does today; where a step does not exist, it says so in §10 rather than
describing a process nobody has implemented.

> **Research prototype. No value, no security claim, not a currency.**
> A release is a tagged build of a prototype, not a network upgrade and not a promise.

The public name is Gram; the distribution, packages, environment variables and artefact names stay
`radix`-prefixed by decision ([`NAMING.md`](NAMING.md)). A release does not rename them.

---

## 1. What a release means here

A release is **a prototype snapshot**: "this commit built, its declared gates passed, and these
byte-identical artefacts were produced from it". It is not a launched network and not a support
commitment. That is the option the project's own release notes decision chose
(the private `_github-setup/06-releases.md` (operator notes, **not shipped in this repository**)), and the release body in
[`release.yml`](../.github/workflows/release.yml) opens with the same three sentences: research
prototype, not a cryptocurrency, no value, no security claim.

Two consequences that a release note must not hide:

* **There is no launched network.** The genesis hash is published
  ([`GENESIS-HASH.md`](GENESIS-HASH.md)) but no third party has reproduced it and no public network
  runs on it; PLAN X-2's "reproduced by third parties" clause is open. A release therefore ships a
  **node and a chain format**, not "the Gram network".
* **A release can invalidate an existing local chain.** Pre-1.0, a consensus or storage change may
  bump `PROTOCOL_VERSION` / `ENVELOPE_VERSION` / `STATE_VERSION` and **refuse** old `chain.json`
  rather than migrate it. D13 is the precedent, and its release notes must say so. This is
  "supported" in the sense of §8 only: the new build starts a new chain; it does not adopt the old
  one.

## 2. The versioning scheme

### 2.1 Scheme

**Semantic Versioning 2.0.0, interpreted for a pre-1.0 project, expressed as a PEP 440 version**
because the shipped artefact is a Python distribution.

* **Shape:** `MAJOR.MINOR.PATCH`. `0.x.y` today.
* **Why SemVer:** the number has to communicate the one thing a user needs to know before upgrading
  a prototype — *may this break my chain, my data or my client?* SemVer is the scheme most people
  already read that way, and `tools/` (`pip`, the SBOM, GitHub) all sort it without custom rules.
* **Why PEP 440:** `pyproject.toml` is the source of truth and `pip` reads it. This is why a
  pre-release is spelled `0.2.0rc1`, not SemVer's `0.2.0-rc.1`.
* **Why 0.x:** the protocol has not passed the launch bar. `1.0.0` is **reserved** for the version
  released only after the D6 go/no-go gate is signed and the genesis hash has been independently
  reproduced (PLAN X-2). Until then a minor bump is allowed to break compatibility.

**What the numbers mean while MAJOR = 0:**

| Change | Version bump |
|---|---|
| A breaking change: any change to a block-hash input (block protocol version, genesis inputs, header layout), the transaction envelope version, a persisted-state schema that refuses the old file, the genesis hash, a removed/renamed RPC route, CLI command, config variable, artefact name, or an API field whose *meaning* changes | **MINOR** (e.g. `0.3.0` → `0.4.0`). A breaking change is never a PATCH. |
| New functionality or a new artefact with no break to the above | **MINOR** |
| A fix that changes none of the above, and nothing a user must do | **PATCH** |
| A candidate build for the next version | `X.Y.Zrc1`, `X.Y.Zrc2` (PEP 440) |

**A "breaking change" is defined by compatibility, not by effort.** It is breaking if an existing
`chain.json`, wallet file, peer, client, release pipeline or operator procedure would stop working,
or would silently mean something different. In this tree the concrete tests are the ones the
protocol already applies:

* does it change an input a block hash commits to (block protocol version is header field 0, the
  genesis version/seed/allocation, the header layout)? That is a hard fork: §2 of
  [`FORK-POLICY.md`](FORK-POLICY.md);
* does it change the transaction envelope version or the signed-message bytes?
* does it change `STATE_VERSION` so an old state file is refused?
* does it remove, rename or change the meaning of a public surface (`/rpc/v1`, `/api`, CLI,
  `RADIX_*` variables, SBOM/artefact names)?

A change to **display formatting** (e.g. E-8's unit rendering) is not breaking when the machine
values are unchanged; a change to the *stored or transmitted* amount is breaking.

### 2.2 Independent version axes

The package version is not the protocol version. A release must state each axis it moves, because
"patch release" says nothing about whether peers can talk:

| Axis | Current | Where | A change means |
|---|---:|---|---|
| release / package version | `0.1.0` | `pyproject.toml` | this document |
| block protocol version | `2` | `radix_testnet/chain.py` (`PROTOCOL_VERSION`/`MIN_PROTOCOL_VERSION`) | hard fork; headers, every block hash, genesis — §2 of [`FORK-POLICY.md`](FORK-POLICY.md) |
| transaction envelope version | `5` | `radix_testnet/chain.py` (`ENVELOPE_VERSION`) | every transaction and its txid invalid |
| p2p wire protocol | `5` | `radix_testnet/p2p.py` (`PROTOCOL_VERSION`) | mixed-version peers cannot connect; upgrade together |
| RPC contract | `1` | `radix_testnet/node.py` (`RPC_VERSION`) | [`RPC.md`](RPC.md) §2 |
| persisted state schema | `10` | `radix_testnet/store.py` (`STATE_VERSION`) | older/newer `chain.json` refused by name |
| genesis version | `v1` | `radix_testnet/params.py` (`GENESIS_VERSION`) | new network identity |
| wallet derivation version | `v1` | `radix_testnet/mnemonic.py` (`DERIVATION_VERSION`) | old phrases derive different keys; a wallet file records its version |

The rule, from [`RUNBOOKS.md`](RUNBOOKS.md) §R4: **an upgrade is a code swap only when these axes do
not move.** A release note that moves one must say which and what an operator does.

### 2.3 The version is declared in several places, on purpose and with a gate

The release version is written by hand in the files below. A bump that updates some and not others
is a silent defect, so `scripts/check_release_version.py` checks them as one fact:

| Declaration | Why it must move with the version |
|---|---|
| `pyproject.toml` `[project].version` | the source of truth: wheel name/version, SBOM name, `pip` metadata |
| `radix_testnet/__init__.py` `__version__` | what `/api/status`, the CLI and the binary report |
| `packaging/version_info.txt` `FileVersion`/`ProductVersion` | the Windows executable's version resource (four-part numeric form) |
| `.github/workflows/release.yml` | it names `radix_core-<version>.build-manifest.json` and the `radix-core-<version>.cdx.json` SBOM in the release notes |
| `sbom/radix-core-<version>.cdx.json` | generated from the declared version; `generate_sbom.py --check` fails if it is missing/stale |
| `Dockerfile` `org.opencontainers.image.version` | the container's own version label |
| `CITATION.cff` `version` | the citation a reader copies |

```console
python scripts/check_release_version.py                 # every declaration agrees
python scripts/check_release_version.py --tag v0.2.0    # …and the tag is v<version> (§3)
```

**Not yet a workflow gate.** Adding one step to `release.yml` would make it mandatory; workflow
files are outside this change's write scope, so today the check is in the release checklist (§11)
and is exercised by `tests/test_release_policy.py`. That is stated here rather than implied away.
The tag is **not** compared with the version by `release.yml` today either — it triggers on any
`v*` tag, so a mismatched tag produces artefacts named after the old version. The check script is
what catches that; the checklist requires it before pushing the tag.

### 2.4 Cadence

**There is no calendar cadence and no nightly/release train.** There is no scheduled release
workflow; `release.yml` runs only on a pushed `v*` tag (or a manual dispatch with an existing tag).
Releases are cut when a coherent set of changes is ready and the gates in §4 are green — not on a
date. A cadence promised before there is a network and on-call would be a fiction, and this project's
standard is that a policy which has never been exercised is a draft. What *is* scheduled and
therefore release-relevant: the slow real-proof suite and the two-runner reproducibility comparison
are cron workflows (§4), not release triggers.

## 3. Branch and tag convention

**Branches.** `main` is the only long-lived branch. There are no release branches and no backports;
a fix lands on `main` and is released in the next version. `main` is intended to be protected by
pull request and the CI checks listed in the private `_github-setup/02-branch-protection.md` (operator notes, **not shipped in this repository**);
that document is a setup instruction, not evidence that the setting is enabled, and **there is one
person**, so "required review" is deliberately zero there. The repository cannot verify GitHub
branch-protection state from inside the tree; this document does not claim it is on.

**Tags.** One tag per release:

```console
git tag -a v0.2.0 -m "Gram testnet 0.2.0"
git push origin v0.2.0
```

* **Annotated tags only.** A lightweight tag is a moving pointer with no tagger or message.
* **The tag is exactly `v` + the declared version** — `v0.2.0`, never `0.2.0`, never `v0.2.0-final`,
  never a tag on a different commit than the one CI ran on. `scripts/check_release_version.py --tag`
  enforces this by inspection.
* **The tag is created after CI is green on that exact commit.** Pushing a tag whose commit's CI was
  red or never ran is how a release ships untested.
* **Tags are never moved or deleted after publication.** If a release is wrong, the fix is a new
  version — the publish job re-upload with `--clobber` exists for retrying a failed job, and using it
  to replace a good release's bytes is forbidden.
* **One historical release predates this document.** The first release used `v0.1.0-alpha`
  (the private `_github-setup/06-releases.md` (operator notes, **not shipped in this repository**)); it is left as published.
  The convention above applies from the next release.
* Release notes are **handwritten** from the template in
  the private `_github-setup/06-releases.md` (operator notes, **not shipped in this repository**) and the `notes.md` block in
  `release.yml`; there is no CHANGELOG file and no release-note generator. The notes must carry the
  honesty line, the version axes that moved (§2.2), the hashes the publish job computed, and the
  signature status.

## 4. What must be green before a release

### 4.1 The gates that exist and run on the pushed commit

`.github/workflows/ci.yml`, on `push` and `pull_request`:

| Job | What it proves |
|---|---|
| `python 3.11`, `python 3.12`, `python 3.13` | the fast suite (`-m "not slow"`), on three interpreters |
| `rust (the ported prover and verifier - 69 tests)` | `cargo test`, including a Python proof verified by Rust |
| `rust (archived Candidate-A harness)` | the archived track cannot rot into an unbuildable state |
| `the Rust prover behind the testnet seam` | builds both Rust binaries and runs the Rust-backend tests **and** the value-binding forgery test in both backends |
| `docs` (its step is "Every relative markdown link resolves") | no document promises a file that is not there |
| `launch gate is closed` | `MAINNET_SWITCH` is not open |
| `sbom is current` | `scripts/generate_sbom.py --check`: SBOM, locks and `pyproject.toml` agree |
| `dependency audit` | `pip-audit` on `runtime.lock`, `build.lock`, `test.lock`; any advisory fails |
| `two builds are byte-identical` | `scripts/check_reproducibility.py --wheel`: two in-place builds plus one from a different absolute path |

### 4.2 The release workflow's own preflight

`release.yml` runs, on the tagged commit:

1. `preflight`: `generate_sbom.py --check` and the three `pip-audit` lock audits. **It does not run
   the Python test suite**; the tests are required by §4.1's rule (green CI on that commit), not by
   the release job. A release is therefore only as tested as the commit's CI.
2. `build` on `windows-latest`, `macos-latest`, `ubuntu-latest`, `wheel`, `android`: see §5.
3. Each `build` matrix job (Windows/macOS/Linux) **smoke-tests its artefact** before upload: it starts the binary, fetches
   `/api/status`, and asserts the node serves **and that the faucet is funded**. **That smoke test is currently broken at HEAD** and is
   recorded here rather than described as passing: it asserts `status["faucet"]["balance"] > 0`,
   but since L-8's burn the shipped genesis allocation is hash-to-key and unspendable, so a fresh
   node reports a faucet balance of **0** (measured on this tree: `faucet 0`, `genesis 4000`,
   `minted 0`). The binary does serve; the assertion is stale. Fixing it is a workflow change outside
   this document's write scope and is tracked in §10.
4. `publish` hashes every asset into one `SHA256SUMS`, verifies it, and creates the release.
5. `sign` signs when the operator has configured GPG or Sigstore; otherwise it attaches nothing and
   writes an explicit notice (§6, §10).

### 4.3 Gates that are NOT part of a release today

Stated because "green CI" does not cover them:

* **The slow real-proof suite is not run on a tag.** It is schedule-only (`slow suite (real proofs)`,
  cron `17 3 * * 1`) because a ~90-minute push gate gets cancelled. Recommended for a release but
  not required by automation; `docs/REPRODUCIBILITY.md` §8's checklist runs only `-m "not slow"`.
* **The two-runner reproducibility comparison is not awaited by `release.yml`.** It runs on a tag
  push in parallel; the release `publish` job does not wait for `compare`. The checklist (§11)
  requires a human to confirm the comparison is green **before announcing** — but a release can be
  created before that check finishes.
* **macOS reproducibility is not measured**, so it is not gated (§6).
* **The Android APK is debug-signed and excluded from the reproducibility claim** (§5, §6).
* **No secrets/keystore/platform-signing gate**: Windows Authenticode, macOS notarisation and a
  release Android keystore need operator certificates that do not exist here (§6).
* **No version/tag consistency gate in the workflow** (§2.3), no release-notes/spelling gate, no
  CHANGELOG gate.

## 5. How artefacts are produced

All builds are **native**: PyInstaller cannot cross-compile, so each platform is built on its own
runner. `SOURCE_DATE_EPOCH` is the tagged commit's timestamp, and the toolchain is pinned so two
builds of the same commit can be compared. The build entry point is `packaging/build.py`, which
refuses to run when the installed toolchain differs from `packaging/requirements/*.lock`.

| Job / runner | Command | Artefact | Notes |
|---|---|---|---|
| `build (windows-latest)` | `python packaging/build.py --only binary` | `RadixTestnet.exe` → `RadixTestnet-windows-x64.exe` | unsigned, so SmartScreen warns |
| `build (macos-latest)` | same | `RadixTestnet` → `RadixTestnet-macos` | ad-hoc signed by PyInstaller; reproducibility unmeasured |
| `build (ubuntu-latest)` | same | `RadixTestnet` → `RadixTestnet-linux` | |
| `build (wheel)` | `python packaging/build.py --only wheel` | `radix_core-<version>-py3-none-any.whl` | pure Python, cross-platform |
| `build (android apk)` | `./gradlew assembleDebug` | `RadixTestnet-android.apk` | **debug keystore, not reproducible**, excluded from O-1; verified with `apksigner verify` |
| `publish` | layout + `sha256sum` | `SHA256SUMS`, `*.build-manifest.json`, `sbom/*.cdx.json` | one manifest authenticates every asset |

Every build job uploads `dist/<binary>`, `dist/SHA256SUMS` and `dist/build-manifest.json`; the
manifest records CPython patch, PyInstaller, hooks-contrib, setuptools, pip, platform and
`SOURCE_DATE_EPOCH`, so a hash difference can be attributed rather than guessed. What "reproducible"
does and does not mean — including the measured Win/Linux identical builds and the open macOS/Android
gaps — is [`REPRODUCIBILITY.md`](REPRODUCIBILITY.md).

## 6. How artefacts are verified

**Automated, during the release:**

1. the per-platform smoke test (§4.2 — currently failing on the stale faucet assertion, §10);
2. `publish` writes one `SHA256SUMS` over every asset and verifies it with `sha256sum -c`;
3. `sign`, when configured, signs `SHA256SUMS` **and each asset**, and **verifies a signature before
   uploading it**; GPG and Sigstore keyless are the two implemented options (§7 of
   [`REPRODUCIBILITY.md`](REPRODUCIBILITY.md));
4. `reproducible-build.yml` builds the same commit twice on fresh Windows and Linux runners and
   fails if the two hashes differ (cron weekly and on tag pushes; **not awaited** by the release).

**By a user:**

```console
gpg --verify SHA256SUMS.asc SHA256SUMS     # if GPG-signed; or cosign verify-blob with the .bundle
sha256sum -c SHA256SUMS                    # Linux; macOS: shasum -a 256 -c
```

plus the SBOM (`radix-core-<version>.cdx.json`, CycloneDX 1.5) for the dependency inventory and the
`build-manifest.json` for the exact toolchain. Windows/macOS platform signatures are **not**
implemented (Authenticode/notarisation need operator certificates), so a user of those artefacts
verifies the hash/signature of the released bytes, not the OS trust chain.

**What is not verified:** that the artefact came from an audited build (no audit), that the binary
matches its source (reproducibility proves that only for the platforms measured), and that a
release is fit for a network (there is no network — §1).

## 7. How a release is published

1. **Decide the version** per §2 and update every declaration in §2.3 in one commit. Run
   `python scripts/check_release_version.py`.
2. **Green gates.** The exact commit has green CI (§4.1), all preflight steps of §8 of
   [`REPRODUCIBILITY.md`](REPRODUCIBILITY.md) are done, and the slow suite has been run manually
   (recommended).
3. **Write the release notes** from the template: honesty line first, the version axes that moved
   (§2.2), what works/does not, artefact hashes (filled in after `publish` if using the workflow's
   asset list).
4. **Tag and push** an annotated tag that equals the version (§3):
   `git tag -a v0.2.0 -m "Gram testnet 0.2.0" && git push origin v0.2.0`.
5. **Watch the workflow**: `preflight` → `build`/`wheel`/`android` → `publish` → `sign`. A failed
   job is retried; a published asset is never silently replaced (§3).
6. **Verify the published page**: every expected asset is present, `SHA256SUMS` verifies, the SBOM
   is attached, and the signing status is stated (signed, or "unsigned" with the reason). Confirm
   the two-runner `reproducible-build` comparison for the tag is green **before announcing**.
7. **Announce** through a channel that is not this repository. No such channel is staffed today
   (X-5 is open); an announcement made from a document that only the author reads is not an
   announcement, and this policy does not pretend otherwise.
8. **Immutability** (publishing the release so assets cannot be replaced) is recommended in
   the private `_github-setup/06-releases.md` (operator notes, **not shipped in this repository**) *after* the hash pipeline is
   routine; it is a GitHub setting, not something this tree can enable, and it is not on today.

## 8. Support window, and what "supported" means at this stage

**There is no launched network, no service level, no on-call rota and no bug bounty.** One person
maintains the tree; [`INCIDENT-RESPONSE.md`](INCIDENT-RESPONSE.md) says the same in its first
paragraph. Support is therefore a statement about what will be answered and fixed, not a promise
about when.

| Question | Answer at this stage |
|---|---|
| Which release is supported? | **The most recent tagged release.** A superseded release receives no fixes; there are no backport branches (§3). |
| For how long? | Until the next release supersedes it. There is no time-based support window (e.g. "6 months") because there is no funded maintenance; inventing one would be a promise no one can keep. |
| What does "supported" mean? | We will read a report, say what is known, and fix it in the next release **on a best-effort basis**. It is not "fit for purpose", "production-ready", or "safe to hold value". |
| Which platforms? | **Linux (systemd) and Docker are the only install/upgrade paths that have been rehearsed** ([`PACKAGING.md`](PACKAGING.md)). Windows and macOS binaries are built and CI-smoke-tested but their install/upgrade is **unrehearsed** (O-2 half done); Android is debug-signed and unrehearsed. An artefact being published is not a platform support claim. |
| Is my data compatible across releases? | **Not guaranteed pre-1.0.** A release may bump a version axis (§2.2) and refuse old `chain.json`/wallet files by name. Upgrade/rollback is rehearsed on Linux with `deploy/upgrade-node.sh` (a bad release rolls back automatically; a good one took 5.19 s, a rolled-back one 40.5 s; [`PACKAGING.md`](PACKAGING.md) §7). There is no data migration for a consensus change — D13 refuses v9 state. |
| Are old transactions/peers supported? | No. Envelope and p2p versions are refused by name, not downgraded ([`RUNBOOKS.md`](RUNBOOKS.md) §R4). |
| Security reports? | The latest release is the supported target; report privately per [`SECURITY.md`](../SECURITY.md). There is no bounty ([`INCIDENT-RESPONSE.md`](INCIDENT-RESPONSE.md)). |

**When does this change?** `1.0.0` is reserved for a release after D6 is signed and the genesis hash
is independently reproduced; the support table above should be rewritten at that point, not
incrementally stretched.

## 9. Deprecation and removal policy

**Definition — deprecated** means: it still works, it is announced as going away, the successor is
named, and the release notes carry the deprecation. Unlike a "removed" thing, a deprecated surface
must not change behaviour. The RPC contract already implements the pattern mechanically: a
deprecated alias keeps answering, with `Deprecation: true` and a `Link: <successor>; rel="successor-version"`
header, and an unknown version answers with the list of versions that *are* served
([`RPC.md`](RPC.md) §2).

**Removal** may happen in any release while the version is 0.x, under these conditions:

1. it is announced in the release notes with the successor and what to do;
2. the removed surface **refuses by name** rather than silently misbehaving — D13's version 1 is
   the model: `RETIRED_PROTOCOL_VERSIONS` names it and gives the reason, and a version-1 block is
   not "old but readable";
3. a data-format change bumps the version axis and **refuses the old file by name** with no silent
   migration (state schema 9 → 10, no migration path);
4. published history is **kept, not rewritten**: the superseded genesis hashes and the old
   envelopes stay recorded ([`GENESIS-HASH.md`](GENESIS-HASH.md) history, `docs/CONSENSUS-SPEC.md`
   §15 notes), so an old chain can be identified even though this build will not run it;
5. a test pins the refusal, so "removed" cannot quietly become "accepted again".

**Currently deprecated or retired** (so a client can find them rather than discover them):

| Surface | State | Evidence |
|---|---|---|
| `/rpc/v0` (alias of `/api`) | **deprecated**, successor `/rpc/v1`, deprecation headers | [`RPC.md`](RPC.md) §2 |
| block protocol version 1 | **retired**, refused by name with the D13 reason | `RETIRED_PROTOCOL_VERSIONS`, [`FORK-POLICY.md`](FORK-POLICY.md) |
| transaction envelope versions 1–4 | **retired**, refused by name | `docs/WIRE-V5.md` |
| persisted state schemas ≤ 9 with a chain | **refused**, no migration | `radix_testnet/store.py` `_migrate_v9_to_v10` |

There is no automated deprecation registry outside the RPC descriptor, and no `Deprecation` header on
`/api` or the CLI. A new deprecation must be listed in this table in the same change; a test checks
this document against the code for the two retired-version entries (§11).

## 10. What is not implemented, and what would be needed

Recorded here so the policy is not read as describing machinery that does not exist:

| Gap | Reality today | What closing it needs |
|---|---|---|
| The release-version gate is not in the workflow | `scripts/check_release_version.py` exists, is tested, and is a checklist step; `release.yml` would need one `run:` line | a workflow edit (outside this change's write scope) |
| Tag ≠ version is not enforced in CI | `release.yml` triggers on any `v*`; a mismatched tag builds artefacts named after the declared (old) version | the same workflow step, with `--tag "${{ github.ref_name }}"` |
| The build smoke test asserts a positive faucet balance | **fails at HEAD** because the genesis is burned (measured: `faucet 0`); the node does serve | fix the assertion to check height/tip/serving instead of a balance |
| The slow suite is not a release gate | schedule-only cron | a dispatch input on `release.yml` that waits for the slow suite, or a documented manual run with the tag recorded |
| The two-runner reproducibility comparison is not awaited by the release | runs on tags in parallel; a human must confirm before announcing | make `publish` depend on `compare`, or a documented release-candidate tag first |
| Signing is optional and can be absent | with no operator key the release is unsigned, with an explicit notice | configure `RELEASE_GPG_PRIVATE_KEY`/`RELEASE_GPG_KEY_ID` or `COSIGN_KEYLESS`; platform signing needs certificates |
| No changelog automation | release notes are handwritten from a template | a generator would need a commit-message convention that is not enforced today |
| No release branches/backports | §3 | a second maintainer and a support window (§8) |
| Release immutability not enabled | GitHub setting (manual) | enable after the hash pipeline is routine |
| Announcement channel does not exist | X-5 open | a staffed status page/channel |
| No on-call rota, no bounty | one person | staff; see [`INCIDENT-RESPONSE.md`](INCIDENT-RESPONSE.md) |

## 11. Checklist for a release

- [ ] The intended version and the axes it moves are decided (§2; D6/§8 if it is `1.0.0`)
- [ ] Every declaration in §2.3 updated in one commit; `python scripts/check_release_version.py` passes
- [ ] Release notes written: honesty line, axes moved, what works/does not, hashes, signing status
- [ ] CI green on the exact commit (§4.1); `reproducible-build` planned or already green for the tag
- [ ] Slow real-proof suite run manually and its result recorded (not an automatic gate)
- [ ] `python scripts/generate_sbom.py --check`; `pip-audit` on all three locks
- [ ] `python scripts/check_reproducibility.py --wheel` on a stable tree
- [ ] `python scripts/check_release_version.py --tag v<version>` passes
- [ ] Annotated tag `v<version>` created on that commit and pushed
- [ ] Workflow: preflight → all builds → publish → sign all succeeded; artefact smoke test outcome
      read with §10's stale assertion in mind
- [ ] `SHA256SUMS` and signatures verified; SBOM attached; signing status stated on the release
- [ ] `reproducible-build` comparison for the tag green before announcing
- [ ] Release notes published (and the immutability decision recorded if toggled)
- [ ] If the release moves a protocol/state/genesis axis: [`FORK-POLICY.md`](FORK-POLICY.md) followed
      and old-version operators told to reseat, not migrate

## 12. What keeps this document true

[`../tests/test_release_policy.py`](../tests/test_release_policy.py) runs
`scripts/check_release_version.py`, checks the workflow job names this document lists actually
exist, checks the claims about triggers/signing/Android/slow-suite against the workflow files, and
checks that the version axes quoted here equal the constants in the code. A workflow rename, a
version bump or a policy drift fails the suite instead of ageing silently — the same mechanism
[`UNITS.md`](UNITS.md) and [`FORK-POLICY.md`](FORK-POLICY.md) use.
