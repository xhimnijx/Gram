# What I need from you

Written 2026-12-03 ~02:25. Nothing here is a request for permission — it is a list of *inputs* that would turn
blocked PLAN items into work I can do. Ordered by how much each unblocks.

## Tier 1 — one item each, but they unblock 15+ PLAN items

### 1. A second machine I can reach over SSH (cloud VM or your spare Ubuntu laptop)
**Unblocks:** N-5, F-4, T-8, T-7 (partly), X-3, O-7, O-8, and makes F-7's soak meaningful.
**Why it matters:** every network test in this project runs as *loopback listeners in one process*, and the docs
say so every time. That substitution has a hard limit: it cannot produce propagation latency, partition behaviour,
NAT traversal, or an eclipse attempt from outside. F-4 already **measured a MISS** (26.27 s against a 6 s target)
and the only way to know whether that is a real network property or a loopback artefact is two real hosts.
**What I need:** host/IP, user, key (or password), and permission to install Python 3.12 + Rust there.
**Cheapest version that works:** a single 2 GB VPS (~$5-10/month) is enough for a two-node testnet and a seed node.

### 2. An Android phone (or any phone Android Studio can target)
**Unblocks:** F-1 (on-device proof), W-9, F-6, part of T-10, and closes the "phone-class device" clause that is
currently the *only* thing keeping F-1 open.
**Why it matters:** F-1 measured 24.3 MiB peak proof memory and a 42x margin against a phone budget, and a sourced
2x CPU multiplier giving 0.75 s proofs. All of that is a *projection*. One run on real hardware converts it to a
measurement, and it is the difference between "fits a phone" and "we believe it fits a phone".
**What I need:** adb access, or just the phone plugged into this machine.

### 3. A cryptographer, for a two-day review
**Unblocks:** C-5 (soundness proofs), most of C-3, and G-2.
**Why it matters most:** the **P0-1b value binding is a construction I invented for this project** — a zero row in
the proved matrix and one constant class component per ring member, derived from the anchor ledger. Everything
else in the system is a transcription of a published scheme (SMILE) that has been reviewed by others. This one
thing has **not been reviewed by anybody outside the project, ever**, and the entire anti-inflation property rests
on it. The argument and its open items are in `docs/SOUNDNESS-PROOFS.md`.
It is the single largest correctness risk in the system and it is not a risk I can reduce by working harder.
**What I need:** a name and a budget. Even a hostile blog post would be worth more than the current state.

## Tier 2 — decisions only you can make (no cost, no third party)

Each of these is blocking a ticked-but-stuck item:

| # | Decision | Status / what I need |
|---|---|---|
| 4 | **D11** phone verification budget | **The written trigger has FIRED.** The Rust optimisation re-priced verification to 132-198 ms projected on a phone — inside D11's interim ≤400 ms row and at the edge of the original ≤200 ms row. Needs your signature. |
| 5 | **D12** pruning policy | Proposed: no ring window, no note expiry. Needs your review and signature. |
| 6 | **P0-7's done-when** | Its `10⁹` conservation clause is **deliberately unsatisfiable** — an identity cannot catch a balanced lie. This permanently blocks **M1**. Choose: amend P0-7's clause, or make M1 depend on P0-1 instead. |
| 7 | **W-7** treasury multisig/threshold | Do you want a threshold scheme? If yes I build it; if no it is recorded as declined. Not a vague question — "2-of-3 with the third key offline" is enough for me to work with. |
| 8 | **Treasury destination** | You said "make it into a figure... but basically burn the money" (D10). Confirm: **burned, with the figure published live** — or is there a destination account? |
| 9 | **Section G owners (X-1, D6)** | The go/no-go checklist needs **named humans** against each subsystem. I can draft the checklist and fill in criteria; I cannot name people. |

## Tier 3 — accounts, money, and other people's signatures

| # | What | Unblocks |
|---|---|---|
| 10 | A **domain + DNS** (even a placeholder) | N-6's real DNS seeds, X-3 seed nodes, E-9 |
| 11 | **Legal counsel** in a chosen jurisdiction | E-5, E-6, E-4 (cap table), and E-8 partly |
| 12 | An **audit budget** (two firms) | C-3, T-9, W-11, T-10 — G-3 needs two closed audits |
| 13 | **Comms channels** (status page, support inbox, incident rota) | X-5, O-6's rota half, X-6 |
| 14 | A **second person** to rehearse runbooks | O-5 literally requires "someone who did not write it" — this is the only clause keeping it open |

## Tier 4 — wall clock, if the machine can stay up

| # | What | Needs |
|---|---|---|
| 15 | **F-7 24-hour soak** | ~24 h of uninterrupted machine time. Currently 3.12% done. I can start it and it will finish ~02:30 tomorrow. |
| 16 | **T-5 four-week soak** | ~4 weeks. Same harness, longer. Start now, check later. |

## What I am doing while I wait

Not idle: **O-2** (packaging/Docker/systemd), **O-3** (secrets management, least privilege), **O-10** (release
cadence), **X-7** (fork/emergency policy), **E-8** (units/decimals standard), **O-9** (upgrade/downgrade
rehearsal), and **O-4** (metrics/alerting) are all things I can implement alone, and I am going down that list.
**O-4 is the big one left** — today there is a text log and nothing else, and an operator cannot see tip lag, peer
count or mempool depth without grepping.

## The one thing I want to say plainly

The code is in good shape tonight — **2084+ tests, M0 met, both scalability showstoppers closed, a consensus
vulnerability found and fixed before launch**. What it is *not* is **reviewed**. Every claim about soundness in
this project currently rests on one person's transcription of a paper and one invention that nobody has examined.

That is the gap, and no amount of my working reduces it.
