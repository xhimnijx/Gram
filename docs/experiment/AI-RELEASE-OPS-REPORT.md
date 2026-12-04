# AI release/ops report — mainnet-candidate launch engineering

> **AI role-play experiment — simulated release/ops, no security guarantee, no real launch.**
> Produced by an AI under the owner-authorised experiment D20 ([`../DECISIONS.md`](../DECISIONS.md),
> [`../EXPERIMENT-AI-ONLY.md`](../EXPERIMENT-AI-ONLY.md)). "Owners" below are roles, not people; no
> audit, operator, comms desk, lawyer or independent party stands behind any statement. Nothing here
> launches, authorises or secures a network, and the mainnet gate is closed
> ([`../../radix_core/launch.py`](../../radix_core/launch.py)).

**Tree:** `main`, D20 commit `59fa4de` on base `610d791`. **Date:** 2026-12-04. **Companion:**
[`LAUNCH-CHECKLIST.md`](LAUNCH-CHECKLIST.md). Constants quoted here are pinned by the test suites named
throughout, so a change to one makes a suite fail rather than let this report age silently.

## 0. What "launch candidate" means here

D22 is not recorded, so the only available definition is the experiment's: **a monitored research
network with no value, no sale and no currency claim** — a release candidate plus a published genesis
identity, not a financial launch. Any value-bearing mainnet needs the closed `MAINNET_SWITCH` opened by
real reviewer attestations, which this experiment cannot produce (§8). Headline: **the release and
operations machinery is mostly written and partly rehearsed; the people, audit, ceremony, staffing and
deployment that turn it into a launch do not exist.**

Gates run: release version `0.1.0`, SBOM, links (608), docs truth, `genesis.py check` and
`verify_genesis.py` (23/23), and the closed mainnet gate; the fast suite is the regression gate.

## 1. Release build

### 1.1 Reproducible builds (O-1)

`python packaging/build.py` is the canonical build; [`../REPRODUCIBILITY.md`](../REPRODUCIBILITY.md)
documents it and `scripts/check_reproducibility.py` measures it. The driver fixes `SOURCE_DATE_EPOCH`
(tagged commit time), `PYTHONHASHSEED=0`, `TZ=UTC`/`LC_ALL=C`, strips `PYTHON*` paths, cleans
`dist/`/`build/`, and refuses to build when installed packages differ from the locks; CI installs
`--only-binary=:all:` so no sdist is compiled locally.

**Measured on one machine:** three binary builds (two in place, one from a different absolute path)
byte-identical at `5e2fa1d6…cd8d`, 16,501,305 bytes; three wheel builds identical at `7f9d37fa…8c97`,
135,609 bytes; source snapshot 86 files. Negative control without the epoch differs in exactly three byte
positions (PE timestamp twice, checksum). **Not observed:** cross-machine identity —
`.github/workflows/reproducible-build.yml` compares two fresh runners and has never run (no push from
this session). macOS is unmeasured (ad-hoc signing); Android is debug-signed and excluded; Authenticode
and notarisation lack certificates. The CI `reproducible` job pins `python 3.12`, not the exact patch
(recorded O-1 caveat), while release/reproducibility workflows pin `3.12.10`.

### 1.2 Versioning and release policy (O-10)

[`../RELEASING.md`](../RELEASING.md): SemVer 2.0.0 semantics as PEP 440; `0.x` until the protocol passes
the launch bar; `1.0.0` reserved for a post-D6 approval with an independently reproduced genesis;
"breaking" means compatibility, not effort. Axes: package **0.1.0**, protocol **3**, envelope **6**, p2p **5**, RPC **1**, state **10**, genesis **v1**,
wallet derivation **v1**. The protocol version is header field 0, so any consensus-axis bump changes every
block hash — a new chain identity, not a patch. Seven declaration sites are checked by
`scripts/check_release_version.py`; tags are annotated `v<version>` and never moved. **Gaps:** version check is a checklist step, not a workflow gate; `release.yml` triggers on any `v*` and
does not compare tag to version; no cadence, CHANGELOG, verified branch protection or immutability.

### 1.3 Artefacts, signing, SBOM, licences

Assets: native Windows/macOS/Linux binaries, pure-Python wheel, Android APK, `SHA256SUMS`, per-platform
`build-manifest.json`, and the CycloneDX SBOM. Each build inline-smoke-tests its artefact by asserting the
height-0 tip **equals the published genesis** — catching a build from the wrong protocol version — plus
wallet fingerprint, peer identity, backend and ring parameters.

Signing is implemented but **off by default**: `sign` signs `SHA256SUMS` *and* every asset with an
operator GPG key (`RELEASE_GPG_PRIVATE_KEY` + `RELEASE_GPG_KEY_ID`) or Sigstore keyless
(`COSIGN_KEYLESS=true`), verifying before upload; with neither it is **unsigned, with an explicit
notice**. No key is invented or committed; platform certs are owed.

SBOM: CycloneDX 1.5, 19 components, deterministic, generated from the locks and `--check`-gated in CI
and release preflight. `pip-audit==2.10.1` audits all three locks with **no suppression list** and is
clean. **Licence gap:** the project is MIT ([`../../LICENSE`](../../LICENSE)), but the SBOM carries no
licence field per component and there is no licence-compliance gate.

### 1.4 CI gates; ready vs missing

Push gates (`.github/workflows/ci.yml`): fast suite on Python 3.11/3.12/3.13, Rust prover/verifier with
the Python-proof-in-Rust cross-check, SDK live tests, archived harness, Rust backend seam incl. the
value-binding forgery, docs links + truth, launch gate closed, SBOM freshness, dependency audit,
two-build identity. The 90-minute slow real-proof suite runs schedule/dispatch only; the two-runner
comparison is **not awaited** by the release; release `preflight` checks SBOM/audits but does not run
tests.

**Ready:** build driver, locks, SBOM/audit gates, hash manifests, identity smoke test, version policy and
checker, release workflow with signing machinery, `deploy/upgrade-node.sh` (upgrade 5.19 s; automatic
rollback of a broken release 40.5 s; manual rollback 3.54 s; [`../PACKAGING.md`](../PACKAGING.md) §7).
**Missing:** key/certificates, an observed cross-machine run, tag-vs-version gate, macOS reproducibility,
licence inventory, immutability, an announcement channel.

## 2. Activation gate

### 2.1 What the chain actually has

No on-chain activation exists — no signalling, miner vote or MTP activation ([`../FORK-POLICY.md`](../FORK-POLICY.md)
§3). Compile-time fail-closed gates only: `PROTOCOL_VERSION` **3**, versions 1 and 2 refused **by name**;
`ENVELOPE_VERSION` **6**, 1–5 retired by name; `STATE_VERSION` **10**, older state refused without
migration; `ACTIVATIONS = {"stealth-output": 1}` (a height map that cannot activate a rule on a node that
predates it); `FINALITY_DEPTH = 100` (~3.3 h weak subjectivity); genesis identity via
`RADIX_EXPECTED_GENESIS_HASH` and the p2p genesis comparison. **Network magic is per network:**
`radix-{testnet,devnet,stagenet,mainnet}-v1`; it is inside every signed message but not the genesis header,
so a network's identity is the pair **(genesis hash, magic)**; a shared magic would let networks replay
each other's signatures. V2 keeps the family (`radix-{network}-v2`) with protocol 4 / envelope 7 / state
11 ([`../CONFIDENTIAL-V2-FORK-PLAN.md`](../CONFIDENTIAL-V2-FORK-PLAN.md) §1–§2).

### 2.2 The two activation gates

1. **Mainnet switch (value).** `MAINNET_SWITCH` is **closed** (no trusted reviewer key; genesis not
   finalised; recipient discovery not an allowed value) and a node with `RADIX_NETWORK=mainnet` refuses
   to start (`check_launch_gate`). Opening needs the frozen parameter block (`40fc2e13…`), finalised
   genesis, allowed discovery value and two independent reviewers' Ed25519 attestations over
   soundness/zero-knowledge/qrom/consensus/recipient-privacy; no env var, flag or message can open it.
   **The experiment cannot open this, and must not.**
2. **Experiment activation record (research network).** Proposed, not implemented:
   `docs/vectors/activation-confidential-v2.json` with a fixed schema — feature/kind, protocol 4, min
   protocol 4, envelope 7, a `networks` array of `(network, magic, genesis_hash)`, `review{path, sha256,
   outcome, date}`, `decision{id, path, sha256}`, `status` `blocked|runnable`, `owner_signature`. A
   preflight refuses to start unless the status is `runnable`, the review outcome is `passed` and the
   signature is non-empty. It can carry versions, identities, digests and a signature; it **cannot**
   encode a consensus rule, enforce anything against a block builder, or manufacture a review. Today it
   would read `blocked`: the design review did not pass and the fork machinery is unaudited.

### 2.3 The irreversible part

Freeze the activation-record digests, genesis inputs, magic and parameter hash; publish the hash+magic as
a new current entry plus superseded history in [`../GENESIS-HASH.md`](../GENESIS-HASH.md); require the
reproducibility comparison and preflight green; record D22. Once block zero exists on a value-bearing
network there is **no rollback** ([`../FORK-POLICY.md`](../FORK-POLICY.md) §5.3): a published hash is
never edited to match a node — it is superseded by a new identity, and operators **reseat a new data
directory** rather than migrate. A re-genesis is an owner decision in writing, never a first-30-minutes
action; there is no undo journal, and deep reorg is bounded only by weak-subjectivity finality.

## 3. Monitoring and observability (O-4)

**Exists** ([`../O-4-MONITORING.md`](../O-4-MONITORING.md), tested by `tests/test_o4_monitoring.py`):
`GET /rpc/v1/metrics` behind the same bearer token and rate limits; 34 families / 40 series worst case, no
unbounded labels; the four required signals — tip lag (bounded peer-height table), peers, mempool (64
capacity), disk (free/total, data dir, chain file, WAL, sample age). Warm render 0.60 ms p50 / 1.10 ms
p95, 1.73 ms over authenticated HTTP, flat to height 100,000. `deploy/alerts.yml` has 7 rules with
thresholds, reasoning and runbook anchors (tip lag >3 blocks/5 m, no peers 10 m, mempool >48/10 m, disk
<10 %/1 GiB and <5 %/512 MiB, not-syncing, node-down 2 m); the Grafana dashboard has 18 panels whose
metric names are checked against the live exposition; `deploy/promtail.yml` ships JSONL logs to Loki;
`deploy/logrotate.d/radix-node` bounds the log; `docs/RUNBOOKS.md` §15 is the procedure.

**Missing for launch:** the consuming stack has never been deployed — Prometheus, Grafana, Loki, Promtail
and Alertmanager are not installed here; `promtool` was not run, no dashboard rendered, no alert observed
firing. There is **no paging path**, no **status page** (X-5), no external probe watching the site/node
from outside the host, no genesis-expectation alert in the health path (ABORT-PLAN §7 item 8 names this),
no block-production alert, no launch dashboard for proof rejection, validation time, supply invariants or
network-wide health, no retention plan, and no rehearsal of an alert reaching a human. Monitoring must not
run on the laptop that serves the site (§5); a 30-day owner is needed (X-6).

## 4. Incident response, rollback and comms

**Exists:** [`../INCIDENT-RESPONSE.md`](../INCIDENT-RESPONSE.md) defines SEV-1..4, standing authority
(halt mining, stop a node, rotate RPC token/node key, publish status — **containment only**), the first 30
minutes and disclosure policy. [`../RUNBOOKS.md`](../RUNBOOKS.md) §8 halt, §5 rollback, §4 upgrade, §15
monitoring. [`../ABORT-PLAN.md`](../ABORT-PLAN.md) covers wrong genesis/early blocks: four classes, two
distinct questions (**identity**: `genesis.py preflight`/expected-hash guard; **integrity**:
`chain_tool.py check`), and one decision test — if the fix changes a block-hash input or invalidates
accepted blocks it is a **NEW GENESIS**, otherwise **STOP-AND-FIX**. `scripts/abort_drill.py` (~40 s,
temp dirs) re-run against the current genesis: wrong genesis fresh **3.97 s**, persisted wrong chain
**4.28 s** (4.78 s with evidence), wrong ledger rollback **5.21 s**, early-ledger corruption **3.49 s**,
two nodes on different block zero refuse in **0.01 s** — all measured *after* the operator begins. The
drill corrected six plan claims: integrity tools pass a wrong-genesis chain, and a refused first start is
**not** an empty directory (it already wrote a node key and a wallet keystore from the wrong seed), so
recovery reseats a whole new directory.

**Open:** X-4's done-when is a stagenet rehearsal (T-8), which does not exist; class 4 forks, real
consensus defects, multi-operator disagreement, value-bearing rollback, systemd stop/restart and
detection-when-nobody-is-watching are **UNREHEARSED**. Release rollback is rehearsed on Linux/Docker only
and does not help if a release moved protocol/state/genesis. One person, no rota, no bounty.

**Comms (X-5) does not exist:** no status page, operator channel, support inbox or rota. Minimum set:
(1) incident opened — SEV, known/unknown, action, next-update time, "we do not know yet" where true;
(2) update; (3) resolved/monitoring; (4) new-genesis/abort notice naming the new identity, magic and
genesis hash and the action (**new data directory, set the new expected hash, do not migrate**). None can
be sent until a staffed channel and an independently hosted status page exist, and a human must own them.

## 5. Bootstrap, seeds, DDoS, the tunnel and capacity

**Bootstrap.** N-6 ([`../N-6-DISCOVERY.md`](../N-6-DISCOVERY.md)): static seeds → persisted store → DNS →
gossip; every candidate must answer `hello` on our genesis before taking a slot; store capped at 512, 8
outbound slots, per-prefix cap 2, reserved operator anchors; `serve()` calls `bootstrap()` before HTTP and
`sync_from` when a peer has more work. **Launch gaps:** shipped seeds are **empty**, there is **no seed
node, DNS seed domain or VPS** (O-7/X-3 open); a node without an operator anchor can be eclipsed by a
hostile DNS answer; there is **no periodic discovery/sync loop**, so a node that falls behind after
startup does not heal itself (bootstrap can delay HTTP start up to ~36 s when seeds are dead). Launch
needs ≥2 independently operated seeds (DNS + static), published `(magic, genesis)` pairs, a seed-outage
drill and a "cannot sync" path.

**DDoS.** N-8 ([`../N-8-DOS-HARDENING.md`](../N-8-DOS-HARDENING.md)) gives real depth: one verification
worker with bounded queues and per-peer caps, per-peer verification/data/message budgets, bans and
connection caps, and best-effort relay with counted drops; a flood degrades service while the operator is
still answered. Missing: network-level DDoS protection, anycast/edge filtering for p2p, multi-region
failover (O-8), shared blocklists. Cloudflare protects only the static site's HTTP, **not** TCP 8643 or
any RPC tunnel.

**CGNAT and the Cloudflare Tunnel.** The public site is served from the owner's Ubuntu laptop behind a
**Cloudflare Tunnel** (`cloudflared` systemd service, token-managed), with Tailscale Funnel fallback;
Cloudflare terminates TLS and forwards to nginx on `127.0.0.1:80` ([`../../site/README.md`](../../site/README.md)).
For a launch: (1) the only public web presence depends on **one laptop on a university network** — sleep,
reboot, power or network policy is an outage; (2) CGNAT-friendly, but capacity is the laptop's uplink;
(3) TLS terminates at a third party, a centralisation/traffic-visibility trade a privacy project should
record; (4) the tunnel carries HTTP(S), not the p2p port or a general-purpose node RPC, so it is a
**publishing path, not network infrastructure**; (5) status page and monitoring must not live on that
laptop. A launch needs a small VPS/cloud presence for seeds, monitoring, status page and mirrors;
`BLOCKED.md` notes $5–10/month would make O-7, O-8, X-3, T-8 and F-4/N-5 testable.

**Capacity.** Growth is linear: an empty block ~9.3 KB (~6.7 MB/day, 2.4 GB/year), a spend-bearing block
~129 KB (~93 MB/day, 34 GB/year); at the D7 budget of 0.07–0.15 tx/s that is **20–45 GB/year**
([`../S-8-CAPACITY.md`](../S-8-CAPACITY.md)). The whole-chain/persisted design sets the machine: a
**4-core/48 GB RAM/≥250 GB NVMe/≥10 Mbit** full node is viable ~0.95 year with the incremental writer; a
year at 1 tx/block is ~25.4 GiB, startup peak ~5.8× the state file, and a 1,000,000-block sync is
projected at ~56 GiB / **13.4 h at 10 Mbit/s** ([`../HARDWARE.md`](../HARDWARE.md)). The release targets
120 s blocks, ≤1 MB blocks, 256 transactions, 64 KiB proof cap; one spend is a 23,296-byte proof and
~55.9 KB on the wire (v5), verified in ~60–110 ms in Rust. Network scale: target 50 nodes (M2/F-4),
fork/partition/reorg/restart tested on 100 real loopback nodes (G-5); block propagation on a 50-node
line measured **26.3–26.8 s against a 6 s p95 target**, still missed. Finality is 100 blocks (~3.3 h):
launch comms must say weak subjectivity, not PoW finality.

## 6. Security operations

**Secrets (O-3).** A default install creates only known files, binds only `127.0.0.1:8642`/`8643`, and
byte-scans find no secret value in logs, status routes or the data directory. Wallet keystore is
AES-256-GCM under scrypt `N=2^17` (0600); `node.key` 0600; the systemd unit is hardened
(`NoNewPrivileges`, empty capabilities, `ProtectSystem=strict`, `PrivateTmp/Devices`, seccomp
`@system-service`, `MemoryDenyWriteExecute`, `LimitCORE=0`, `UMask=0077`); the wallet passphrase lives
**outside** the data directory so a backup is not lock plus key. The O-3 audit found four real defects
(data-dir 0755, prover child inheriting the environment, a 0644 secret request file, a broad-mode
passphrase file only warned about) — **all fixed and pinned**. Open: **F5** Windows relies on inherited
ACLs; **F6** `RADIX_GENESIS_SEED` is environment-only; **F7** `wallet --restore "<phrase>"` on argv;
**F8** `node.log`/nonce DB 0644. A launch **must** set a secret genesis seed the operator never prints.

**Release and access control.** No release key exists in the tree; a key must be created offline, backed
up, rotated and published before signing; platform certs are owed. Access control is thin: one
maintainer; branch protection is *intended* but unverifiable from the tree (CI records no required status
checks); release immutability is off; no on-call rota, second reviewer or 2FA evidence; no access review
for the monitoring stack that will hold the RPC bearer token. The Cloudflare tunnel token and DNS live
outside the repo (correct), so their handling is undocumented here.

## 7. Go/no-go table

GREEN = evidence complete; AMBER = machinery exists but a required observation/rehearsal is missing;
RED = not closable by this experiment. Owners are roles.

| # | Gate | Requirement | Owner role | Evidence | Status |
|---|---|---|---|---|---|
| 1 | Release candidate | CI green, two-runner reproducibility, tag == version, signed artefacts | Release engineer | `ci.yml`, `reproducible-build.yml`, `check_release_version.py`, `release.yml` | AMBER |
| 2 | Mainnet activation | Owner decision + two real reviewer attestations | Owner + reviewers | `radix_core/launch.py` | **RED** |
| 3 | Activation record | V2 record written `blocked` with digests + signature | Protocol lead | `CONFIDENTIAL-V2-FORK-PLAN.md` §1 | **RED** |
| 4 | Genesis identity | Inputs frozen, secret seed, hash published, third party reproduces | Genesis lead | `genesis.py check`, `verify_genesis.py` | **RED** |
| 5 | Bootstrap/seeds | ≥2 independent seeds, bootstrap + outage drill green | Ops | `N-6-DISCOVERY.md`, O-7/X-3 | **RED** |
| 6 | Monitoring | Stack deployed, paging proven, external probe, status page | Ops + Comms | [`../O-4-MONITORING.md`](../O-4-MONITORING.md), `deploy/` | **RED** |
| 7 | Incident/abort | Stagenet rehearsal of abort + rollback | Incident lead | [`../ABORT-PLAN.md`](../ABORT-PLAN.md), `abort_drill.py` | AMBER local, **RED** stagenet |
| 8 | Comms | Staffed status page, channel, rota, templates rehearsed | Comms | `INCIDENT-RESPONSE.md`, X-5 | **RED** |
| 9 | DDoS/regions | Edge protection, multi-region failover, region-loss drill | Ops | O-7/O-8 | **RED** |
| 10 | Security ops | Release keys offline, access review, F5–F8 disposition | Security lead | [`../O-3-SECRETS-AND-LEAST-PRIVILEGE.md`](../O-3-SECRETS-AND-LEAST-PRIVILEGE.md) | AMBER |
| 11 | Legal | Entity, jurisdiction, terms, privacy signed by counsel | Legal | E-5 | **RED** |

**Experiment research-network verdict:** no-go on rows 2–6, 8, 9, 11; the candidate may be built, signed
(if a key is supplied) and distributed **as a labelled research prototype without a network**.

## 8. Blockers this experiment cannot close

1. **A real audit — C-3/C-4** (plus T-9 and C-14's audited clause); the launch gate's reviewer
   attestations need real independent keys.
2. **A real genesis ceremony — E-3/X-2/G-6:** three independent, air-gapped parties reproducing the hash
   and allocation. The record says `third_party_reproduction: not-performed`.
3. **Real ops staffing — X-5/O-6/O-5/X-6:** staffed status page, channel, rota, second responder, bounty
   decision, runbooks rehearsed by non-authors.
4. **Legal/corporate — E-5/E-4/E-6/G-8:** entity, jurisdiction, terms, privacy, allocation, governance.
5. **What only a network and calendar give:** 90-day public testnet (G-4/T-7), four-week and 24-hour
   soaks (T-5/F-7), real WAN/NAT/multi-machine tests (F-4/N-5/N-9/T-8), Windows/macOS installs (O-2) and
   a value-bearing rollback procedure that does not exist. **Value:** financial controls, compensation,
   reconciliation and exchange work (E-7/E-9) are out of scope by D20 rule 2 — no sale, no custody, no
   real launch.

---

**AI role-play experiment — simulated release/ops, no security guarantee, no real launch.** A plan for
humans to execute and audit, not a substitute for them. Real audit, genesis parties, legal advice, ops
staffing and the owner's signed D22 remain required.
