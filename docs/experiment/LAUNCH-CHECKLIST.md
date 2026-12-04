# Launch checklist — mainnet candidate (research network, no value)

> **AI role-play experiment — simulated release/ops, no security guarantee, no real launch.**
> Produced by an AI under D20 ([`../DECISIONS.md`](../DECISIONS.md),
> [`../EXPERIMENT-AI-ONLY.md`](../EXPERIMENT-AI-ONLY.md)). Steps marked **[HUMAN]** are outside the
> experiment; the mainnet gate stays closed until real reviewers open it.

**P0 blocks genesis publication; P1 blocks operator onboarding; P2 is the first 30 days.** Run commands
from the repository root on the release commit. Any failed gate, any doubt about the published genesis
hash, or a missing P0 owner stops the launch.

## P0 — before anything is published

### Build and release

1. **Freeze the candidate.** Decide the version and every axis it moves (`PROTOCOL_VERSION`,
   `ENVELOPE_VERSION`, `STATE_VERSION`, genesis version); update all seven declarations in
   [`../RELEASING.md`](../RELEASING.md) §2.3 in one commit.
   `python scripts/check_release_version.py`
2. **Green CI on that exact commit** (`ci.yml`: 3 Python versions, Rust, SDK, docs links/truth, launch
   gate, SBOM, dependency audit, two-build identity). Record the commit SHA.
   `python -m pytest -q -m "not slow"`; `python scripts/check_markdown_links.py`; `python scripts/check_docs_truth.py`
3. **SBOM and dependency audit.** `python scripts/generate_sbom.py --check`; run `pip-audit` on all
   three locks (`packaging/requirements/{runtime,build,test}.lock`). Record the advisory database date.
4. **Slow suite and cross-machine reproducibility.** Run the slow real-proof suite manually and record
   the result (it is not a tag gate), then push the tag candidate and require the `reproducible-build.yml`
   **compare** jobs to be green before announcing. `python scripts/check_reproducibility.py --wheel` first.
5. **[HUMAN] Signing.** Create/restore the offline release key (GPG) or configure Sigstore keyless, set
   `RELEASE_GPG_PRIVATE_KEY` + `RELEASE_GPG_KEY_ID`, publish the public key, and confirm the `sign` job
   attached and verified `.asc`/`.bundle` files. If no key exists, record "unsigned" in the release notes.
6. **Cut the release.** `git tag -a v<version> -m "Gram <version>"`; `git push origin v<version>`. Watch
   `preflight → build/wheel/android → publish → sign`; verify `SHA256SUMS`, the SBOM and the height-0
   smoke test against the published genesis.

### Genesis

7. **[HUMAN] Freeze genesis inputs** and hold the secret seed offline: `GENESIS_VERSION`,
   `RADIX_GENESIS_SEED` (a launch must set it; the default is public), allocation, protocol version,
   network magic. Record the decision in `DECISIONS.md` (D22).
8. **Derive and check the hash** in the node's own environment:
   `python scripts/genesis.py generate --network <network> --seed <secret>` (never print the seed);
   `python scripts/genesis.py check --network <network>`; `python scripts/verify_genesis.py`.
9. **Publish the identity** as a new current entry plus the superseded history in
   [`../GENESIS-HASH.md`](../GENESIS-HASH.md), paired with its magic (`radix-{network}-v1`). A published
   hash is never edited to match a node.
10. **[HUMAN] Third-party reproduction** — at least two independent parties reproduce the hash from the
    published inputs (E-3/X-2). Without this the network is one machine's identity, not a launch.

### Activation

11. **Write the activation record** (V2/experiment schema, `docs/vectors/activation-confidential-v2.json`)
    with network magics, genesis hashes, review/decision `sha256` digests, `status: "blocked"` and
    `owner_signature: null`. Do not write `runnable` before the review and D22 exist.
12. **Preflight the gate.** A build must refuse to start while the record is `blocked`, and refuse
    `RADIX_NETWORK=mainnet` while `MAINNET_SWITCH.is_open` is false:
    `python -c "from radix_core.launch import MAINNET_SWITCH; print(MAINNET_SWITCH.describe_refusals())"`
13. **Set the identity guard in the deployment**, not in operator memory:
    `RADIX_EXPECTED_GENESIS_HASH=<published hash>` in the systemd unit; verify a wrong value refuses to
    start. `python scripts/genesis.py preflight --data-dir <dir>`.

### Bootstrap and monitoring

14. **Stand up ≥2 independent seed nodes** on a VPS/cloud host (O-7/X-3) with published static + DNS
    seeds; confirm bootstrap from an empty data directory reaches and syncs a peer, and record the
    bootstrap report (`peers.bootstrap` event, `/api/status` → `p2p.discovery`).
15. **Deploy the monitoring stack off the laptop:** Prometheus + Alertmanager + Grafana + Loki/Promtail
    using `deploy/prometheus.yml`, `deploy/alerts.yml`, `deploy/grafana/radix-node-dashboard.json`,
    `deploy/promtail.yml`; run `promtool check config`; confirm all 18 dashboard panels render; keep the
    RPC bearer token in a 0600 `credentials_file`.
16. **Prove paging and the external probe:** fire a synthetic alert and record delivery; add an external
    HTTP probe for the site and a genesis/height check, and confirm the status page is hosted
    independently of the serving laptop.
17. **Add the missing launch alerts:** genesis mismatch, no block for N intervals, proof-rejection rate,
    supply invariant, sync-stalled; link each to a runbook section.

### Comms and rollback

18. **[HUMAN] Staff comms (X-5)** — status page URL, operator channel (mailing list/Matrix), support
    inbox, launch-week rota, and the four templates in
    [`AI-RELEASE-OPS-REPORT.md`](AI-RELEASE-OPS-REPORT.md) §4 reviewed by a non-author.
19. **Re-run the abort drill on this build:** `python scripts/abort_drill.py` (~40 s; result in
    `experiments/x4-results/abort-drill.json`). Confirm the two checks are distinct (`genesis.py
    preflight` = identity, `chain_tool.py check` = integrity).
20. **Rehearse rollback of a bad release** on the target OS: `sudo bash ./deploy/upgrade-node.sh --list`;
    `sudo bash ./deploy/upgrade-node.sh --rollback <backup>`; record times and the unchanged
    height/tip/wallet fingerprint/node key. This does **not** roll back a protocol/genesis change.
21. **Write the incident decision record** in advance: class (1a/1b/2/3/4), evidence commands and
    results, STOP-AND-FIX vs NEW GENESIS, who decided, what was published, recovery and verification.

## P1 — before opening the network to operators

22. **Publish the operator package:** genesis hash + magic, expected-hash line, release hashes/signatures/
    SBOM, bootstrap seeds, ports, minimal hardware spec (4-core/48 GB RAM/250 GB NVMe/10 Mbit), and the
    "no value, research prototype" warning.
23. **Publish the go/no-go record** (the §7 table from the release report) with named role owners (D6/X-1).
    Any RED row means **no-go**.
24. **Deploy a second node independently** (not the same host) and prove it joins, syncs and agrees on the
    tip; then kill one seed and confirm the network still joins.
25. **Rehearse the status-page text** with a non-author audience and confirm it can be updated while the
    main laptop is down.
26. **Rehearse the halt procedure:** stop + mask the unit, preserve the data directory, restart and
    verify height/tip/fingerprint/node key (`docs/RUNBOOKS.md` §8.1).
27. **Confirm capacity headroom:** free disk ≥3× the 12-month estimate (20–45 GB/year at the D7 budget),
    measured sync time, and a block-production plan that does not rely on a single miner. Record that
    50-node propagation measured 26.3–26.8 s against the 6 s target.

## P2 — post-launch, days 0–30

28. **Day 0:** watch tip lag, peers, disk, mempool, block production and proof rejection; confirm the
    first blocks carry the published genesis ancestry and the supply invariant.
29. **Daily:** run `chain_tool.py check` on each operated node; compare tips across seeds; check
    `error`/`warn` log rates; confirm the external probe; update the status page once.
30. **Weekly:** re-run `scripts/abort_drill.py`; verify backups (phrase separate from the data
    directory); review RPC token, allowlist, tunnel token and release-key custody.
31. **Day 30:** publish the retro (X-8) with incident log, alert firings, capacity actuals vs estimates and
    the still-open human blockers (C-3/C-4, E-3, E-5, X-5); decide continue-or-shut-down, value out of scope.
32. **Stop conditions at any time:** a consensus split, two tips at one height, a wrong-genesis start, a
    supply discrepancy, loss of the release key or genesis seed, or a status page that cannot publish →
    halt, contain, preserve evidence, and do not re-genesis under time pressure.

## What this checklist cannot contain

**[HUMAN]** independent audit (C-3/C-4), real multi-party genesis ceremony (E-3), legal sign-off (E-5),
staffed operations (X-5), platform signing certificates, the two reviewer attestations that open
`MAINNET_SWITCH`, and the owner's written decisions. Every P0 step that depends on them is **RED — not
attempted**, and the launch is a no-go until they exist.

---

**AI role-play experiment — simulated release/ops, no security guarantee, no real launch.**
