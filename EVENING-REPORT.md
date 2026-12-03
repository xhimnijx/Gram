# Evening report — 2026-12-03

> **Dated record.** The numbers below are true statements about the date named above, not current claims; where they differ from today's figures, the current values are in `docs/ESTIMATOR.md`.


**The one line:** the value-binding construction that was broken this morning is replaced, the forgery is
dead three ways, three adversarial reviews found one critical defect and fixed several more, and the site is
built and one DNS record away from live. `main` is green: full suite **2,352 passed**, slow suite **134
passed**, and `cargo test --release` clean.

---

## What changed, in the order it mattered

### 1. The money is no longer forgeable (P0-1b)

This morning an independent review demonstrated that the value-binding construction did not bind value: an
attacker could plant a key in the ring pool and declare any amount, with a genuine proof the real verifier
and the real chain accepted. I reproduced it — 999,999,999 atoms minted from a 1-atom note, with
`total_supply()` still reporting `consistent: true`.

The fix is a **class row**: the proved matrix is `[A; A'; 0]`, and every ring member carries a component on
the identically-zero row — `0` when the anchor ledger records the declared value under it, `1` otherwise. The
extractor gives `M·s* = c*·E_ι`, so the zero row yields `0 = c*·b_ι`; because `b_ι` is a **constant**,
`b_ι = 1` forces `c* = 0`, which the extractor excludes. The filter is exact **given SMILE's extraction
theorem the scheme already assumes** — no new assumption.

- The forgery cannot be built (the prover refuses by name), no proof exists over a statement that stamps the
  spender out, and a genuine proof made over the attacker's own lying statement is refused by both verifiers.
- Cost: 22,528 → **23,296 B** per proof; a 2-in-2-out spend 109,022 → **111,070 B**.
- Hard fork: protocol version 3, envelope 6, new genesis `1101e0d5…`, all published with the superseded hash
  kept and dated.
- Side effect: the statement is now injective in the raw ring, so the old ring-respelling malleability closes.

### 2. Three adversarial reviews, one critical find (C-10, C-15, C-5)

Summary lives in [`docs/REVIEWS-2026-12-03.md`](docs/REVIEWS-2026-12-03.md). The findings that mattered:

- **CRITICAL — the Rust prover's mask seed travelled on the child's command line.** A captured seed plus a
  published proof recovers the spend secret, and the reviewer executed that recovery end to end. Fixed
  properly: the seed is gone from the process boundary, and the mask stream is now derived inside the child
  from the proving transcript — which also closes the gap where the Rust masks were not bound to the message
  or the statement, while the Python signer already was.
- **The Rust/Python differential suite had been dead** for the whole change: every test errored in a fixture
  that still implemented the retired construction, and CI never saw it because the file is `slow`. It runs
  again (9 passed) and now covers the class row through both verifiers.
- **The estimator was pricing a superseded matrix** because the scripts omitted `class_rows`. Re-run against
  the real instance: **2^153.9** classical / 2^179.5 MATZOV, not 2^154.8 / 2^180.3.
- **The extraction argument was too strong.** The reviewer's correction — the extractor is *relaxed* — is now
  what the spec says, and it exposed a real gap: `verify_tagged` accepted any polynomial as a class
  component. It now refuses anything but the constant 0 or 1.
- **Fixed on the side:** the recovery phrase no longer has to be on argv (`--restore-file`, stdin), the node
  no longer retains the decrypted passphrase, wallet secrets are out of default `repr`s, and the environment
  can no longer choose the binary that receives the proving secret.

### 3. The honesty corrections

- **The effective anonymity set is not 1,024, and never was.** A verifier derives from public data which ring
  members hold the declared value; for an ordinary amount that is **1 of 1,024**. This is bounded by
  `supply / value` and is a consequence of public amounts, not of the binding rule — the retired construction
  leaked identically, so the claim was wrong before the fix too. Now stated in
  [`docs/ANONYMITY.md`](docs/ANONYMITY.md), the README and a dated correction in D2.
- **Batch verification built a different statement from consensus.** A reviewer saw it and concluded it "is
  not called by the chain", which was true and beside the point: a verification path that describes a
  different statement is worse than none. It now builds the class-row statement.

### 4. The wallet is local, not a browser tab

The launcher opened the wallet in the user's shared browsing session — history, extensions, other tabs,
a syncing profile. It now opens a **standalone app window with its own throwaway profile**, falls back to the
browser only if no Chromium-family engine exists, and `--window none` / `--window browser` remain available.
The HTTP API was already loopback-only and refuses a non-loopback bind.

### 5. The site, self-hosted

`gram.maximgil.com` is a static page — no build step, no JavaScript, no third-party origins — that leads
with the limitations rather than burying them.

It is **not** hosted by GitHub. `host-site.sh` in the repository root does the whole setup on an Ubuntu
machine: installs nginx, publishes `site/` to `/var/www/gram`, writes the server block, enables nginx at
boot, optionally obtains a Let's Encrypt certificate, and prints the DNS and port-forwarding steps. Re-run it
to update; `--uninstall` to stop.

The script was validated end to end in a real Ubuntu with systemd: config accepted by `nginx -t`, page served
200 with the right title, stylesheet served as `text/css`, missing paths 404, and `nginx` reported **enabled
and active** — so it survives a reboot.

**What you still have to do:** the DNS record (`gram.maximgil.com` → this machine's public IP), the router
forward for TCP 80/443 (or a tunnel if the machine is behind CGNAT), and `--tls` once DNS resolves.

---

## What is not done, and why

- **The extraction argument needs a human.** It has now been *corrected once by a reviewer*, and everything
  above is conditional on SMILE knowledge soundness, which the repository records as unwritten. That is the
  first thing a cryptographer should read.
- **M2/M3, M4, M7** from the side-channel review: the Windows temp-file ACL and hard-kill leftovers (both
  solved by piping the request on stdin), keystore scrypt parameters below current guidance, and no
  zeroisation outside the systemd unit. Recorded, not silently dropped.
- **The F-1 device-profile evidence is quarantined** in [`docs/BLOCKED.md`](docs/BLOCKED.md). Its profiler
  now reports one attempt per proof where the real prover averages ~6, a set-matrix multiplication count of
  zero, and 0.14 s against a measured ~1.5 s. Re-running reproduces those numbers, so they are self-consistent
  and wrong. The module is `slow`-marked rather than skipped, and the blocker says what unblocks it. Making it
  pass against numbers that are not the prover's would have been the easy and wrong fix.
- **Anonymity is a product decision, not an engineering one.** Restoring a real 1,024-member set needs hidden
  amounts (C-1), which is a different proof system and a research programme.

---

## How to check any of this

```bash
python -m pytest -q -m "not slow"          # 2,352 passed
python -m pytest -q -m "slow" --ignore=tests/test_f1_prover_device.py   # 134 passed
cd proof_rust && cargo test --release      # 72 + 8 + 3 + 1
python scripts/genesis.py check            # five superseded hashes re-derive
```

Every number in the documents names the command that produced it. That rule exists because this project has
now produced **eight** claims that were right when written and wrong when read, three of them today.

---

## Later the same evening

Three more batches landed after the report above was written, all merged to `main`:

**The proving request stopped being a file (C-10 M2, M3).** The two findings had the same root cause -- the spend
secret existed on disk -- and therefore the same fix: the request travels on the child's stdin. The child's argv is
now `[binary, proof]`. Three separate tests were pinning that seam and all three failed correctly; they now pin the
stronger property, that the work directory is **empty** while the child runs.

**A documentation gate instead of a documentation habit.** `scripts/check_docs_truth.py` derives the figures
documents quote from the code -- proof and wire sizes, protocol and envelope versions, estimator output, the genesis
hash -- and refuses a current document that states a superseded one. A document that declares itself a dated record
in its first lines is exempt. Its own regression test inserts each class of stale claim and requires the checker to
catch it, because a checker that has never failed is indistinguishable from one that cannot fail. CI runs it in a
~1-minute `docs` workflow for documentation-only changes, so a markdown edit no longer starts the 11-minute matrix.

**Three desktop applications.** `gram-wallet`, `gram-node` and `gram-miner`, as separate programs for Windows, macOS
and Linux, each with its own data directory and none starting, finding or talking to another. They are Tk windows
(stdlib) over this repository's engine, packaged with PyInstaller, and the build **refuses to finish if a packaged
binary cannot start**. CI builds and selftests all three on all three platforms and uploads a zip, a dmg and a deb.
The wallet window is read-only and says so; the miner mines its own chain and says so. Both are honest limitations
rather than missing buttons.

Four defects only a real packaged build could find were fixed on the way: the entry stub swallowed `--selftest` and
hung behind a window nobody could click; a `--windowed` build has no stdout, so the first selftest waited 180 seconds
for output that cannot exist; the engine runner deadlocked on an stdin pipe nothing fed; and `binary_path()` assumed
a checkout, so the engine bundled inside the application was not found.
