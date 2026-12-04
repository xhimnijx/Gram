# The site as a living view of the network — direction and rules

**Status: direction, not work started.** The owner wants the project site to become a *flex on the network*:
live visualisations of payments as they happen, pushed to the limits of what HTML can do. This file records the
ambition, the rules that keep it honest and compatible with the project's privacy claims, and a phased path that
starts with something truthful and static rather than with a mock-up that lies.

Nothing here is scheduled or promised. The shipped site today is a static page served from the owner's laptop
through a Cloudflare Tunnel (`site/README.md` records that deployment), and the network runs only on testnets.

## What "live" must mean

A visualisation of payments is a claim that payments are happening. The project's own rules about numbers apply
double here:

1. **Real data or an explicit label.** Every live view is fed either by a real node on a named network
   (`testnet`, and later whatever is actually live) or by committed synthetic data labelled **demo**. A demo
   animation is never presented as live activity, and a dead node produces a visible "feed unavailable" state,
   not a frozen or invented stream.
2. **The number names its source.** Each view states the endpoint and field it reads (e.g. "block height and
   transaction count from the public read-only endpoint `/api/network/summary`"). If the claim cannot name the
   command or endpoint that produced it, it does not go on the page.
3. **No third-party infrastructure.** Same rule as today's page: no CDN, no analytics, no third-party fonts,
   scripts or images. Everything is served from the repository; any library is vendored with its licence.

## The privacy constraint is the hard one

The network exists to make payments private, so the site must not become the deanonymisation channel that the
protocol refuses to be. Two different regimes:

* **Shipped protocol (public amounts).** Block and transaction summaries, aggregate counts, fee and value
  distributions are public ledger data. They may be visualised, with the usual honesty about what they reveal
  (the current limits page already says amounts are visible and the effective anonymity set is small).
* **Confidential V2 (D15, private amounts).** Once amounts and ring membership are hidden, a "live payments"
  view built from per-transaction fields risks rebuilding the link the cryptography removed -- timing, fee
  fingerprints, ring correlations, decoy reuse. The design rule is therefore:
  * visualise **aggregates** (blocks per minute, transaction count, fee totals, ring-size distribution), never
    individual payment identity or amount;
  * apply an aggregation threshold and delay before a transaction contributes to a visualised bucket, so a
    single payment is not identifiable from the animation;
  * per-transaction animation, if it exists at all, shows a **ring**, not a payer: the flow can be rendered as
    an anonymised "one of these 1,024 participated" event, which is what the proof itself states;
  * any proposed view that needs the network's privacy review is listed and reviewed in `docs/ANONYMITY-V2.md`
    terms before it is built.

The site must not be able to answer "who paid whom" better than the network does. If a view cannot be built
without that, it is not built.

## Architecture (options, not decisions)

* **Feed.** A single same-origin endpoint on the host that the nginx server block proxies to a local read-only
  node API (`/api/...`), so the page needs no CORS games and the node is never exposed directly. Prefer
  Server-Sent Events (one-way, restart-friendly, works through Cloudflare) over WebSockets for a public feed;
  fall back to polling when SSE is unavailable.
* **Snapshot fallback.** A small committed snapshot (height, counts, last N aggregate buckets) is served when
  the node is down, labelled with its timestamp, so the page is never a blank or a lie.
* **Rendering.** Plain HTML/CSS plus Canvas or WebGL2, no framework needed. The visuals should derive from the
  actual data structures of the protocol -- a 1,024-member ring, a lattice, a block lattice growing -- rather
  than generic crypto-conference decoration.
* **Budgets.** The page stays usable on an integrated GPU: interactive at 60 fps where the effect is
  interactive; a static poster under `prefers-reduced-motion`; keyboard and screen-reader equivalents for every
  live number; total first-load JS small enough to fit in the repository's own docs (target well under 250 KB
  uncompressed, excluding optional heavy views loaded on demand).
* **Availability.** The site is hosted on one laptop behind a tunnel today. A "live" page must degrade to the
  snapshot when the laptop sleeps; the page's own honesty section says so.

## Phased path

1. **Static, deterministic "network postcard"** (no live feed): a page generated from a committed snapshot that
   renders one beautiful, truthful frame and states its source and timestamp. This proves the visual language
   without any live-data risk.
2. **Read-only public feed**: add `/api/network/summary` + `/api/network/blocks` to the host's nginx as a
   proxy to a local node, commit a small SSE consumer, and render aggregate block/transaction activity with an
   "unavailable" state. Review the fields against the privacy rules above before publishing.
3. **Interactive protocol views**: ring-membership animations (anonymised), range-proof/commitment explainers
   driven by real statement shapes from this repository, lattice visualisations grounded in the actual
   parameters -- explanatory content first, spectacle second.
4. **Stress the medium**: full-screen WebGL scenes on a `/live` route, with a performance budget, a no-JS
   fallback, reduced-motion mode, and an explicit "this is a testnet, do not infer value" banner until a real
   network exists.

Each phase has its own review: privacy fields (phase 2+), performance/a11y (phase 3+), and a check that every
number on the page names its endpoint or command (all phases).

## What this is not

* Not a dashboard of real user activity on a live money network -- there is no such network.
* Not permission to animate fake "payments" and call them live. Demo data is labelled demo, always.
* Not built with a third-party chart library from a CDN, and not dependent on any external service.
* Not a reason to weaken the privacy design to make a nicer animation.

## Done-when (for the first two phases)

* A committed snapshot page exists and every number on it traces to the snapshot file and the command that
  produced it.
* A same-origin read-only feed exists, is rate-limited and read-only, serves through the deployed nginx/tunnel,
  and the page shows a clear unavailable state when it stops.
* The privacy review of the exposed fields is written down, and no per-payment identity or (post-D15) amount is
  ever exposed by the feed.
* The page meets the performance/a11y budget, including reduced motion and a no-JS-readable core summary.
