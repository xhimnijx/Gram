# The versioned RPC contract (PLAN A-1)

> **TESTNET - NO VALUE - NO SECURITY CLAIM.** This is a research harness. The RPC below is
> meant to make remote access to a *test* node legitimate rather than impossible. It is not a
> production API and the token it uses is not a bank-grade secret management story.

This document is the **contract** for `/rpc/v1`, the node's authenticated, versioned HTTP
surface: the routes, the request and response shapes, the auth model, the rate-limit budget,
the pagination rules, the TLS options and the versioning/deprecation policy.

`docs/CLI.md` documents the *other* HTTP surface: `/api/...`, the unversioned protocol the local
browser GUI and the CLI drive. That one is not part of this contract, is deliberately
unauthenticated, and is protected only by the A-2 loopback rule. The two surfaces are served by
the same listener and the same process.

A test enforces this document: `tests/test_testnet_rpc_auth.py` fails if a route in
`radix_testnet/node.py::RPC_V1_ROUTES` is missing from this file, and
`tests/test_testnet_rpc_contract.py` fails if the route table and the handler's dispatch
disagree. The numbers (limits, page sizes, status codes) are likewise checked against the
constants in `node.py`, so the document cannot drift away from the build without the suite
turning red.

The contract has a **machine-readable form** as well:
[`rpc/v1.openapi.json`](rpc/v1.openapi.json), an OpenAPI 3.1.0 document generated from
`RPC_V1_ROUTES` by `scripts/generate_rpc_spec.py`, and the Python SDK is generated from it by
`scripts/generate_rpc_sdk.py`. Section 13 describes the schema, what in it is validated versus
descriptive, the generated SDK, and the drift gates that keep all three in step.

---

## 1. Two surfaces, and why the versioned one was added rather than replacing the old one

| | `/api/...` | `/rpc/v1/...` |
|---|---|---|
| what it is | the local GUI protocol (A-2, A-5) | the external contract (A-1) |
| authentication | none | `Authorization: Bearer <token>` |
| protects it | the loopback bind rule (A-2), Origin/Host/Content-Type checks | a shared bearer token, TLS, rate limits |
| versioning | none; it may change with the GUI | path version `v1` + contract integer |
| rate limits | none | per token and per IP |
| pagination | `limit` only on `blocks`/`history`, capped server-side | `limit` + `cursor` on every unbounded list |
| remote use | not a supported way to use it | supported, over TLS, from a documented contract |

The A-2 work already made `/api/send` unreachable on any non-loopback bind. That is a
**deployment rule, not authentication**: it makes remote spending impossible instead of making
legitimate remote access possible, and the other `/api` routes (reads, `mine`, `settings`,
`addressbook`) stayed unauthenticated on a network bind. A-1 closes that gap by adding a surface
that a remote client can authenticate to, while leaving `/api` exactly as the GUI expects it.
Replacing `/api` in place would have broken the GUI and the CLI for no security gain, and would
have given the GUI a contract it does not need (the GUI is on the same machine).

The **explicit decision** about spending: the deprecated legacy route `/api/send` keeps the A-2
rule unchanged (loopback listener only, no exceptions), and the versioned `POST /rpc/v1/send`
is allowed on **any** bind **provided a token is configured**, because the credential is exactly
what the legacy route lacked. With no token configured the versioned route answers `503` and
serves no data at all. See section 3 for the limits of a shared token.

---

## 2. Versioning, and what "deprecated" means here

### Path version

The version is in the path: everything this contract describes lives under `/rpc/v1`. A breaking
change (a removed route or field, a changed meaning, a changed status code for the same
condition) gets a new path version; a new `/rpc/v2` is added rather than silently redefining
`v1`. Additive changes (a new field, a new route) are backwards compatible and do **not** change
either version number.

### Contract integer and header

Every response from `/rpc/v1` carries:

```http
X-Radix-RPC-Version: 1
X-Request-Id: 3f1c8a0b9d2e4f66
```

`X-Radix-RPC-Version` is the integer contract version defined in
`node.py::RPC_VERSION`. A client that must branch on behaviour can read it without parsing the
path or the body. `X-Request-Id` is a per-request identifier that also appears in the node's
JSONL log (`node.log`) for refusals and rate limits, so a report can be correlated with a log
line. It is not an authentication nonce and carries no ordering or replay meaning.

### Discovery

`GET /rpc/v1` is the one route answered without a token. It returns the machine-readable
contract: the contract name/version, the supported path versions and their status, the route
list with per-route auth and pagination flags, the rate-limit budget and page limits, and
whether this deployment has a token and TLS configured. It contains **no chain, wallet, mempool,
peer, settings or address-book data** — a test asserts that. It exists so a client can tell what
it is talking to before it has credentials, which is what makes the versioning usable rather
than decorative.

Note that the descriptor *does* say whether authentication is configured. That is not a secret
(the answer is observable from the `401`/`503` behaviour anyway) and it tells an operator
immediately that their token file was not picked up.

### A deprecated route says so; it does not vanish

The unversioned surface has a version name too: `/rpc/v0/...` is an **alias** of `/api/...`.
`GET /rpc/v0/status` is exactly `GET /api/status`; `POST /rpc/v0/send` is exactly `POST
/api/send` and therefore keeps the A-2 loopback rule. Responses on the alias carry:

```http
Deprecation: true
Link: </rpc/v1>; rel="successor-version"
X-Radix-RPC-Version: 0
```

so a client that pinned the old shape is told, in the response, that it should move to
`/rpc/v1` — and keeps working in the meantime. The underlying `/api` routes themselves are
**not** marked deprecated, because they remain the supported local GUI protocol; `/rpc/v0`
exists to give an external client a named, deprecated attachment point.

An unknown version does not disappear into a bare `404`: `/rpc/v2/...` answers `404` with a
body that lists the versions that *are* served (`v1`, and the deprecated `v0`), so a client can
tell "wrong version" from "wrong path".

---

## 3. Authentication

### The scheme

A **bearer token** in the `Authorization` header:

```http
Authorization: Bearer <token>
```

Bearer rather than an HMAC-signed request, deliberately. An HMAC would add per-request
integrity and replay protection, but it would also add a second protocol (canonicalisation,
clock skew, a nonce store) that has to be built and reviewed, on a testnet where TLS already
provides integrity and confidentiality on the wire. The token is a shared credential and the
limits of that are stated below rather than papered over. Replay of a captured request is
possible against a listener that is not TLS-protected; that is why TLS is mandatory in the
deployment guidance (section 5) and why the CLI refuses to send a token over cleartext to a
non-loopback host.

### Where the token lives

Authentication is configured by `rpc.json` in the node's data directory:

```json
{
  "token_file": "rpc-token"
}
```

- `token_file` may be relative to the data directory or absolute. The file holds **one token per
  line**; blank lines are ignored; several lines are allowed so a token can be rotated with an
  overlap window. Each token is 32–256 visible ASCII characters and may not contain whitespace.
- The file must **not** be group- or world-readable on POSIX. The node refuses to start
  otherwise, with a `chmod 600` message: this file is the wallet's spending credential, and a
  refusal at startup is better than a credential silently readable by every local user.
- The token is re-read **on every request**, so rotation is: write the new token into the file
  (atomically), keep the old line for one overlap window if clients need one, then remove it.
  Revocation of a token is removing it from that file; there is no separate revoke call and no
  restart is needed. A token file that becomes unreadable or unusable while the node runs fails
  closed with `503`.
- For ephemeral deployments and CI, the environment variable `RADIX_RPC_TOKEN` may carry a
  single token instead of `token_file`. It is read once at startup, so it cannot be rotated
  without a restart. **Configuring both is refused**, and a malformed value in either place
  refuses to start rather than silently disabling authentication.
- **With neither configured, the node still starts** (loopback GUI use must not require a
  token), the descriptor reports `auth.configured: false`, and every authenticated route
  answers `503 auth_not_configured`. There is no "serve the data unauthenticated because no
  token was set" fallback.

Generate a token with any CSPRNG, for example:

```bash
python -c "import secrets; print(secrets.token_urlsafe(32))" > /var/lib/radix/rpc-token
chmod 600 /var/lib/radix/rpc-token
chmod 700 /var/lib/radix
```

### The token never appears in a URL and never in a log

- Only the `Authorization` header is accepted. A `token`, `access_token`, `api_key`, `apikey`,
  `bearer`, `password` or `secret` query parameter is refused with `400 token_in_url`, because
  URLs end up in proxy logs, browser history, shell history, `Referer` headers and crash dumps.
- The node never logs the token, the `Authorization` header, or a raw candidate. Log lines carry
  a **token id** — the first 16 hex characters of `SHA-256(token)` — which lets an operator say
  *which* configured token made a request without the log being a credential. Client addresses
  appear in rate-limit/auth log events only as a short hash (`client:<16 hex>`), not verbatim.
- The audit path logs refusals (`rpc.unauthorized`, `rpc.rate_limited`) without request bodies
  and without headers.
- Comparison is constant-time (`hmac.compare_digest`) against each configured token, and the
  comparison loop does not stop at the matching token, so the timing does not reveal which line
  of the file matched.

### Honest limits of this model

This is a **single shared bearer credential**, not identity. State the consequences plainly:

| Limit | Consequence |
|---|---|
| No per-user identity | every authenticated request is the same principal; the log cannot tell two clients with the same token apart except by IP hash |
| That principal is the wallet | any token holder can `POST /rpc/v1/send` and spend from the node's wallet, and can `POST /rpc/v1/mine`, change settings and rewrite the address book. There is no read-only token and no separate spend scope |
| No revocation without rotation | there is no token registry, so removing a token means editing the file (which is a rotation of the shared credential). `rpc.json`/`token_file` are the only controls |
| Replayable if captured | a bearer token has no per-request binding; send it only over TLS (or loopback) |
| No clock/nonce protocol | by design, see above; the trade is simplicity and TLS for replay resistance |
| Rate limits are per node, not global | two nodes have independent budgets; a token used against both is limited separately |
| A token in the file is trusted | the file's permissions are the boundary; the node checks mode on POSIX but Windows ACLs are the operator's job |

If any of those are unacceptable, use a private network (WireGuard/Tailscale) *instead of*
exposing the port, and give the token only to machines that may spend. This document does not
pretend the token is multi-user authorization.

---

## 4. Errors

Refusals from `/rpc/v1` use one shape:

```json
{
  "error": {
    "code": "invalid_token",
    "message": "the bearer token in the Authorization header is not one of this node's tokens",
    "contract": 1
  }
}
```

Codes:

| HTTP | `code` | Meaning |
|---|---|---|
| 400 | `bad_request` | malformed JSON body, non-object body, or a page parameter that is not usable |
| 400 | `unknown_parameter` | a query parameter this route does not define (a typo, not silently ignored) |
| 400 | `token_in_url` | a credential was sent in the query string; use the `Authorization` header |
| 400 | `invalid_cursor` | the cursor was not issued by this node for this list, or is stale (section 7) |
| 400 | `rejected` | the node refused the operation; `message` is the node's own reason (bad address, amount, proof, nothing to mine, ...) |
| 401 | `unauthenticated` | no usable `Authorization: Bearer` header |
| 401 | `invalid_token` | a token was presented and it is not configured on this node |
| 404 | `not_found` | not a `/rpc/v1` route (the response lists what is served) |
| 404 | `unknown_version` | `/rpc/<something else>/...`; the response lists the served versions |
| 405 | `method_not_allowed` | the route exists but not for this method; `Allow` header names the methods |
| 408 | `timeout` | the request body did not arrive within the read deadline |
| 411 | `bad_request` | a POST without a `Content-Length` header |
| 413 | `request_too_large` | body over `MAX_REQUEST_BODY` (1 MiB) |
| 415 | `unsupported_media_type` | a POST without `Content-Type: application/json` |
| 429 | `rate_limited` | a rate-limit budget is exhausted; `Retry-After` says when to come back |
| 500 | `internal` | a bug; the traceback is in `node.log`, not in the reply |
| 503 | `auth_not_configured` | the node serves the descriptor but no authenticated route until a token is configured |
| 503 | `auth_unavailable` | a token *was* configured but cannot be read or is unusable right now (fail closed) |
| 503 | `storage_degraded` | the node's state database cannot be written (disk full, `ENOSPC`): writes — mining, sending, replacing — are refused, reads are served, and the first later successful save clears the mode (`docs/S-8-CAPACITY.md`) |

Every refusal carries `X-Radix-RPC-Version`, and every request carries `X-Request-Id`.

Because browsers must not read this API cross-origin, `/rpc/v1` sends **no CORS headers** and
answers no preflight. It is not a browser API; the browser surface is the loopback GUI.

---

## 5. TLS

**Decision: the node can terminate TLS itself, and it also supports (and recommends for a
public name) a TLS-terminating proxy in front of a loopback-bound node.** Both are supported
deployments; neither invents a certificate story — an operator supplies PEM files, and the node
refuses to start if they do not load.

### Option A — the node terminates TLS

`rpc.json`:

```json
{
  "token_file": "rpc-token",
  "tls": {
    "cert_file": "tls/server.crt",
    "key_file": "tls/server.key"
  }
}
```

- Both paths are required together, are PEM, may be relative to the data directory (so
  `ProtectHome=true`/`StateDirectory` still work) or absolute.
- The certificate chain and key are loaded at startup with `ssl.SSLContext.load_cert_chain`;
  a missing file, a mismatched key, an unparseable certificate or an encrypted key the node
  cannot read makes the node **refuse to start** with the loader's reason. It never falls back
  to cleartext. Minimum protocol version is TLS 1.2.
- The handshake runs in the per-connection worker thread under the same 15 s read deadline as
  the rest of the request, so a client that opens a socket and sends no ClientHello cannot
  stall the accept loop; the existing 64-connection cap bounds concurrent handshakes.
- `Strict-Transport-Security` is **not** sent. The node cannot know whether the operator's
  clients should pin the scheme for the whole host, and this is a testnet.

Then point clients at `https://host:port/rpc/v1/...`. The CLI verifies certificates normally
(`--url https://...`); a self-signed certificate therefore needs to be trusted by the client's
CA store (or the deployment uses option B with a public certificate).

### Option B — a TLS-terminating proxy in front of a loopback node (recommended for a public name)

Keep the node on loopback and expose only `/rpc/v1` through the proxy. This is the only
supported way to publish the node, because it keeps the unauthenticated `/api` surface
unreachable from the network (A-2 governs `/api/send`; the rest of `/api` is still
unauthenticated). Caddy example:

```caddyfile
rpc.example.org {
    # Only the versioned contract is exposed. /api/* stays on the node's loopback interface.
    handle /rpc/* {
        reverse_proxy 127.0.0.1:8642
    }
    handle {
        respond "not found" 404
    }
}
```

nginx example:

```nginx
server {
    listen 443 ssl;
    server_name rpc.example.org;
    ssl_certificate     /etc/ssl/rpc.example.org.crt;
    ssl_certificate_key /etc/ssl/rpc.example.org.key;
    ssl_protocols       TLSv1.2 TLSv1.3;

    # Authorization is forwarded by default; make sure the log format does NOT include it
    # (nginx's default combined log format does not log request headers).
    location /rpc/ {
        proxy_pass http://127.0.0.1:8642;
        proxy_set_header Host $host;
        client_max_body_size 1m;
    }
    location / {
        return 404;
    }
}
```

Proxy caveats, stated rather than hidden:

- The node sees every client as the proxy's IP, so the **per-IP rate limit becomes a
  single shared budget** for all clients behind that proxy. The per-token budget is the one to
  plan against. The node deliberately does **not** trust `X-Forwarded-For`: the header is
  attacker-controlled and trusting it would allow trivial per-IP limit bypass.
- The proxy must not add the `Authorization` header to its access log, and must forward it
  unchanged. Caddy and nginx do not log headers by default; strip anything custom.
- The `Host` header check that protects `/api` (DNS rebinding) does not apply to `/rpc/v1`,
  which is authenticated by the token instead. A rebinding page cannot read a bearer token from
  localhost, and it cannot set `Authorization` on a CORS-simple request.

### Cleartext

A plain HTTP listener on a non-loopback address with a token configured is a token on the wire.
The node logs `rpc.token_over_cleartext` and prints a warning at startup; it does not refuse to
start, because a loopback-bound node behind a TLS proxy legitimately looks like that from
inside the machine. The **CLI**, which does know the URL it was given, refuses to send a token
to a non-loopback `http://` URL.

---

## 6. Rate limits

Every `/rpc/v1` request consumes from **two** token buckets, and both are refilled continuously
(not a fixed window, so there is no burst at a minute boundary):

| Scope | Burst | Sustained | Applies to |
|---|---|---|---|
| per IP | 40 | 240 requests/minute | every request, including `401` refusals and the descriptor |
| per token | 20 | 120 requests/minute | requests authenticated with that token |

Why these numbers: a monitoring client polling `/rpc/v1/status` every 10 s uses 6 requests a
minute; a wallet driving `send`/`mine` uses a handful. 120/minute per token leaves an order of
magnitude of headroom while bounding a leaked or misconfigured client loop. The per-IP budget is
roughly twice the token budget so it does not trip before the token budget in normal use, but a
client that never authenticates is still bounded — that is what stops a token-guessing loop
from being free. Neither limit can be configured; they are part of the stated budget in
`node.py` (`RPC_IP_BURST`, `RPC_IP_PER_MINUTE`, `RPC_TOKEN_BURST`, `RPC_TOKEN_PER_MINUTE`).

Tracked buckets are capped at 1024 keys (per-IP buckets). When full, buckets idle for ten
minutes are dropped, then the least recently used. A source address cannot grow the table
without limit.

Every `/rpc/v1` response reports the budget it just consumed:

```http
RateLimit-Limit: 120
RateLimit-Remaining: 118
RateLimit-Reset: 60
RateLimit-Policy: 120;w=60
RateLimit-Scope: token
```

`RateLimit-Limit` is requests per window (60 s), `RateLimit-Remaining` is whole requests left,
`RateLimit-Reset` is seconds until the bucket is full again, and `RateLimit-Scope` says which
budget the numbers describe (`token` once authenticated, `ip` before that).

On exceed, the request is **refused with a 429**, never silently dropped:

```http
HTTP/1.1 429 Too Many Requests
Retry-After: 7
RateLimit-Scope: token
```

```json
{"error": {"code": "rate_limited", "message": "the per-token rate limit is exhausted; retry after 7 s", "contract": 1, "retry_after": 7}}
```

`Retry-After` is a whole number of seconds (≥ 1) derived from the actual bucket state, so a
client can sleep and retry rather than guess. A refusal consumes no token budget from the other
scope beyond the request that made it. The first denial in a burst is logged
(`rpc.rate_limited`); the rest are not, so an attacker cannot turn the limiter into a log
amplifier. A throttled client that waits gets served: the bucket refills.

---

## 7. Pagination

Three routes can return a list that grows without a bound: `/rpc/v1/blocks`,
`/rpc/v1/history` and `/rpc/v1/mempool`. They take:

| Parameter | Meaning |
|---|---|
| `limit` | page size, integer **1–200** (default **50**). Above the maximum, or `0`/negative, is `400 bad_request` naming the bound — not a silent clamp |
| `cursor` | opaque continuation token from the previous reply's `page.next_cursor`. At most 512 bytes; URL-safe base64; do not parse or construct it |

The reply carries the list under its usual key plus a `page` object:

```json
{
  "blocks": [
    {"height": 7, "hash": "aa...", "nonce": 3, "transactions": 2, "timestamp": 1700000000},
    {"height": 6, "hash": "bb...", "nonce": 0, "transactions": 0, "timestamp": 1699999880}
  ],
  "page": {
    "limit": 2,
    "count": 2,
    "has_more": true,
    "next_cursor": "eyJhIjo2LCJrIjoiYmxvY2tzIiwidiI6MX0",
    "max_limit": 200
  }
}
```

`next_cursor` is `null` exactly when `has_more` is false; a client stops there. `count` is how
many entries are in this page (it can be less than `limit`, or zero, at the end), and
`max_limit` is the documented maximum, so a client can discover it rather than hard-code it.

### Cursor stability — what it guarantees and what it does not

The cursor names the last entry returned, not an offset, so a page does not shift when the list
grows at the front:

- **blocks** — newest first by height; the cursor is anchored to a height. A block mined between
  two pages does not duplicate or skip entries in the older pages. If the height no longer
  exists (the node adopted another chain, i.e. a reorg, or the data directory changed), the
  cursor is refused with `400 invalid_cursor` and the client restarts from the first page.
- **history** — confirmed entries newest-first by (height, transaction index), then pending
  entries from the mempool. Confirmed history is anchored the same way as blocks and is stable
  while the tip grows. The pending section is a live view: if a transaction is mined or evicted
  between two pages, a cursor pointing into that section can go stale and is refused rather than
  returning a shifted page.
- **mempool** — insertion order; a cursor names a transaction id. Mempool entries are live, so a
  transaction mined between pages invalidates a cursor into that list (again: `400
  invalid_cursor`, restart).

A denied stale cursor is deliberate: silently returning a sliced list that has moved would
duplicate or skip items, and a client cannot detect that from the payload. A `400` it can.

What is *not* paginated, and why: `/rpc/v1/accounts` is bounded at four accounts by the wallet
derivation, and the address book and settings are the operator's own small stores (a
multi-user address book is not a thing this node has). If any of those ever becomes a list a
remote client can grow without bound, it gets the same `limit`/`cursor`/`page` contract
rather than a different one.

Examples:

```bash
# first page of 200 blocks
curl -s -H "Authorization: Bearer $(cat rpc-token)" \
     "https://rpc.example.org/rpc/v1/blocks?limit=200"
# next page: use page.next_cursor verbatim
curl -s -H "Authorization: Bearer $(cat rpc-token)" \
     "https://rpc.example.org/rpc/v1/blocks?limit=200&cursor=eyJhIjo2LCJrIjoiYmxvY2tzIiwidiI6MX0"
```

---

## 8. The routes

All routes are under `/rpc/v1`. Except for the metrics route (Prometheus text, see below), a
trailing slash is tolerated and the path is otherwise exact; `GET` routes take no body; `POST`
routes require `Content-Type: application/json` and a JSON object body (an empty body is `{}`).

| Method | Path | Auth | Paginated | Purpose |
|---|---|---|---|---|
| GET | `/rpc/v1` | no | no | the contract descriptor (section 2) |
| GET | `/rpc/v1/metrics` | yes | no | Prometheus text exposition: tip lag, peer counts, mempool depth, disk pressure and node health (O-4) |
| GET | `/rpc/v1/status` | yes | no | chain, wallet, node and RPC status |
| GET | `/rpc/v1/blocks` | yes | **yes** | blocks from the tip down |
| GET | `/rpc/v1/mempool` | yes | **yes** | transactions waiting for a block |
| GET | `/rpc/v1/history` | yes | **yes** | confirmed transactions from blocks, then pending ones |
| GET | `/rpc/v1/accounts` | yes | no | wallet accounts, balances, addresses, spent state |
| GET | `/rpc/v1/addressbook` | yes | no | saved contacts |
| POST | `/rpc/v1/addressbook` | yes | no | save (or replace) one contact: `{"name": ..., "address": ...}` |
| GET | `/rpc/v1/settings` | yes | no | saved settings |
| POST | `/rpc/v1/settings` | yes | no | merge settings: a JSON object of keys to values |
| POST | `/rpc/v1/send` | yes | no | **build and sign a spend from this node's wallet** and submit it |
| POST | `/rpc/v1/mine` | yes | no | mine the mempool into a block; optional body `{"allow_empty": true}` on testnet/devnet mines a coinbase-only block (result carries `coinbase_only`) |
| POST | `/rpc/v1/tx` | yes | no | submit an already-built wire transaction |
| POST | `/rpc/v1/replace` | yes | no | replace a pending transaction with a higher-fee one, or cancel it (PLAN W-8) |

`POST /rpc/v1/mine` refuses an empty mempool by default (`400 rejected`, "nothing to
mine"). On **testnet/devnet only**, `{"allow_empty": true}` mines a consensus-valid
coinbase-only block -- the product's first-coin path (`gram miner`); the result reports
`coinbase_only`. Stagenet/mainnet refuse the flag. The legacy `/api/mine` mirror accepts the
same body, or `?allow_empty=1` for compatibility.

`GET /rpc/v1/metrics` is the one route whose **successful** body is not JSON: it answers
`text/plain; version=0.0.4; charset=utf-8`, the Prometheus exposition format. Refusals on it
(a missing or wrong token, a rate limit) still use the JSON error envelope, like every other
route. `/metrics` is a conventional alias and `/api/metrics` is its `/api` mirror -- all
three are answered by the same handler and require the **same bearer token**, because an
unauthenticated monitoring endpoint would leak peer and mempool activity. The metric set, the
bounded-cardinality rule and the measured cost are in
[`O-4-MONITORING.md`](O-4-MONITORING.md); the deployment files are
`deploy/prometheus.yml`, `deploy/alerts.yml` and
`deploy/grafana/radix-node-dashboard.json`.

Behaviour of the write routes is the node's existing behaviour, unchanged by the versioned
surface: `send` runs the real tagged ring signature (~0.5–2 s with the Rust prover, ~1–2 minutes
with the Python reference oracle), `mine` refuses an empty mempool with `400 rejected`, `tx`
verifies an externally built transaction instead of signing, and settings/address book are
persisted beside the chain.

### 8.1 `POST /rpc/v1/replace` — replacement and cancellation (PLAN W-8)

There is **no fee market in this chain** (section 8.2); a replacement is not a bid. It evicts
one pending payload and puts a higher-fee transaction that spends the same tags in its place,
so only one of the two can ever be mined. `docs/FEES-AND-REPLACEMENT.md` is the relevant
document; the contract is:

```json
{"id": "<txid>", "tx": {"v": 3, "...": "..."}}
```

```json
{"id": "<txid>", "to": "gramm1...", "amount": 90, "fee": 25}
```

```json
{"id": "<txid>", "cancel": true, "fee": 25}
```

* `id` is the full transaction id or a unique prefix (the 16-character short form
  `mempool`/`history` print). An ambiguous prefix is `400 rejected`, never guessed.
* `tx` submits a replacement built and signed elsewhere; the node verifies it and does not
  sign. `to`/`amount` and `cancel` make the node sign from its wallet (slow, like `send`);
  passing `tx` together with them is a `400`.
* `fee` is required with the signing forms and must be strictly greater than the pending
  transaction's fee (the original's fee is in `mempool`/`history`).
* Success returns `{"id", "txid", "replaced", "replaced_txid", "fee"}`: the short and full ids
  of the replacement, the short and full id of what it superseded, and the new fee.
* Refusals are `400 rejected` with the node's own reason: a fee that is not strictly higher, a
  different tag set or declared inputs, a proof/anchor/balance failure, or
  **"too late to replace this transaction: it was already mined in block N"**. Nothing is
  evicted on a refusal.

`/api/replace` is the same operation on the unauthenticated loopback surface. Like `/api/send`
it makes this node sign with its wallet, so it is subject to the same A-2 rule: **served only
by a loopback listener**, reported as `rpc.replace.enabled` in `/api/status`.

The same A-2 decision applies to `POST /rpc/v0/replace`, which is the `/api/replace` alias and
therefore loopback-only; remote replacement needs the bearer token of `/rpc/v1/replace`.

### 8.2 Fees, memory-pool fields and history fields

`GET /rpc/v1/status` carries the same `fees` object as `/api/status`, which states the
uncomfortable true thing: inclusion is not fee-ordered. `minimum_fee_atoms` is 1,
`recommended_fee_atoms` is 1, `market` is `false`, and `inclusion`/`ordering` say that every
pending transaction is included in the next block this node mines, ordered by transaction id
(PLAN L-2). A higher fee only matters for (a) paying the miner, (b) the full-mempool eviction
rate (`mempool.eviction`), and (c) satisfying the replacement rule. Do not client-side invent a
priority fee; there is no priority.

`/rpc/v1/mempool` entries carry `txid` (full id; `id` remains the 16-character short form) and
`replaceable` (whether the payload is still anchored to the tip and may be replaced/cancelled).
`/rpc/v1/history` entries carry `txid`, `confirmations` (blocks on top of a confirmed
transaction, `0` for a pending one), `label` (the operator's saved name, or `null`) and
`replaceable` (pending only). These are additive fields; the existing fields keep their
meaning.

### 8.3 The `/rpc/v1/status` payload

`GET /rpc/v1/status` is the same payload the local `/api/status` returns, plus:

```json
{
  "api": {
    "version": "v1",
    "contract": 1,
    "auth": {"scheme": "bearer", "configured": true},
    "tls": {"enabled": true}
  },
  "rpc": {
    "bind": "127.0.0.1",
    "send": {"enabled": true, "refusal": null, "short": null, "route": "/rpc/v1/send"},
    "replace": {"enabled": true, "refusal": null, "short": null, "route": "/rpc/v1/replace"}
  }
}
```

so a client can see — before trying — whether this deployment can authenticate it and whether
`send`/`replace` are available. On a node with no token, both `enabled` fields are `false` and
`short` says there is no bearer token configured; the legacy `/api/status` `rpc.send` and
`rpc.replace` blocks keep their A-2 meaning (loopback vs not) and are unchanged by this document.

---

## 9. Minimal client session

```bash
# 1. What does this node serve? (the only unauthenticated route)
curl -s http://127.0.0.1:8642/rpc/v1 | python -m json.tool

# 2. Authenticated status
curl -s -H "Authorization: Bearer $(cat /var/lib/radix/rpc-token)" \
     http://127.0.0.1:8642/rpc/v1/status

# 3. Page through blocks (newest first, 50 at a time by default)
curl -s -H "Authorization: Bearer $(cat /var/lib/radix/rpc-token)" \
     "http://127.0.0.1:8642/rpc/v1/blocks?limit=10"

# 4. Spend from the node's wallet (the token authorises this)
curl -s -X POST -H "Authorization: Bearer $(cat /var/lib/radix/rpc-token)" \
     -H "Content-Type: application/json" \
     -d '{"to": "gramm1...", "amount": 100, "fee": 10}' \
     http://127.0.0.1:8642/rpc/v1/send
```

The shipped CLI speaks the same contract: `--token-file` (or `RADIX_RPC_TOKEN`) switches every
command from the legacy `/api` paths to `/rpc/v1`, adds the header, and passes `--limit`/
`--cursor` through. See `docs/CLI.md`.

---

## 10. Deployment checklist

1. `chmod 700` the data directory; `chmod 600` the token file; write the token with
   `secrets.token_urlsafe(32)` or better.
2. Put `rpc.json` with `token_file` (and `tls`, if the node terminates TLS) in the data
   directory. A typo in `rpc.json` refuses to start rather than silently disabling auth.
3. Prefer: node on `127.0.0.1`, TLS proxy in front exposing only `/rpc/*` (section 5, option B).
4. Do not expose `/api/*` to a network. It is unauthenticated by design; A-2 only withholds
   `/api/send` there.
5. Give the token only to machines that may spend the node's wallet, and rotate it by editing
   the token file.
6. Watch `rpc.unauthorized` and `rpc.rate_limited` events in `node.log` and in the journal.
7. Keep the node's data directory (and therefore the keystore, chain and token) out of backups
   you would not trust with a wallet.

---

## 11. What this is not

- Not multi-user authorization. One shared token, one principal, full wallet authority. See the
  table in section 3.
- Not a browser API: no CORS, no cookies, no sessions. The browser-facing surface is the local
  GUI.
- Not a JSON-RPC or gRPC implementation: it is a small REST/JSON HTTP contract. There is no
  batching, no subscriptions/streaming, no protocol negotiation beyond the path version and the
  descriptor.
- Not mTLS, not OAuth, not per-request signatures. Each of those is a reasonable future
  addition on top of the versioned surface; none is claimed here.
- Not a fix for the `/api` surface. `/api` remains the unauthenticated loopback GUI protocol;
  A-2 keeps `/api/send` off network binds, and A-1 does not change that.
- Not a substitute for a private network. If you do not need the public shape, a WireGuard or
  Tailscale address plus the token is smaller and safer.

---

## 12. Tests

- `tests/test_testnet_rpc_auth.py` — the token model: 401/503 behaviour, constant-time
  comparison path, rotation without restart, the token never landing in a URL or a log, the
  descriptor leaking no data, malformed `rpc.json`/token files refusing to start.
- `tests/test_testnet_rpc_limits.py` — the two budgets, the 429 + `Retry-After` behaviour, the
  headers, and that a throttled client recovers.
- `tests/test_testnet_rpc_pagination.py` — page sizes, the documented maximum, cursor
  continuation and stale-cursor refusal for blocks/history/mempool.
- `tests/test_testnet_rpc_contract.py` — versioning: the version header on every reply, the
  descriptor matching `RPC_V1_ROUTES`, unknown versions listing the served ones, the `/rpc/v0`
  deprecation headers, and this document covering every route.
- `tests/test_testnet_rpc_tls.py` — a PEM certificate is accepted, a malformed one refuses to
  start, and an HTTPS client can use the contract.
- `tests/test_testnet_cli_token.py` — the shipped CLI as a client of this contract: the
  versioned path, the Authorization header, pagination pass-through, and the refusal to send
  a token over cleartext HTTP to a non-loopback host.
- `tests/test_testnet_rpc_hardening.py` and `tests/test_testnet_rpc_send_binding.py` — the A-2
  guarantees, unchanged and still passing.
- `tests/test_rpc_codegen.py` — the machine-readable schema: it covers exactly
  `RPC_V1_ROUTES`, the generated SDK has a method for every route/method pair, both generators
  pass `--check` byte-for-byte, and a real node is driven through the generated client
  (section 13).

---

## 13. The machine-readable schema and the generated SDK

The contract above now has a machine-readable form, and the Python SDK is **generated** from it
rather than hand-written. This is what closes PLAN A-1's last clause; the contract itself (the
routes, codes, limits and deployment rules) did not change to make it possible.

### 13.1 The schema

[`rpc/v1.openapi.json`](rpc/v1.openapi.json) is an OpenAPI 3.1.0 document covering every route
in `radix_testnet/node.py::RPC_V1_ROUTES`. It is generated, not maintained by hand:

```bash
python scripts/generate_rpc_spec.py           # write docs/rpc/v1.openapi.json
python scripts/generate_rpc_spec.py --check   # fail if the committed file is stale
```

The generator imports `RPC_V1_ROUTES` — the same table that drives dispatch, the descriptor and
the documentation test — so a route cannot exist in the code and not in the schema, or the other
way round. Two optional metadata keys in that table carry the facts the schema needs and cannot
derive: `list_key` is the response key of a paginated route's list, and `content_type` marks the
one route whose 200 body is not JSON (`/metrics` answers Prometheus text). The descriptor does
not emit them; they describe the route table, not a client-visible wrapper.

**What is validated and what is descriptive.** The schema does not claim more than the code
enforces:

| Part of the schema | Status |
|---|---|
| route/method set, per-route bearer requirement, pagination flags, purpose | **validated**: imported from `RPC_V1_ROUTES` |
| `limit` (integer 1–200, default 50) and `cursor` (opaque, at most 512 bytes) on the three paginated routes | **validated**: `rpc_page_params` refuses anything else with `400`, never clamps |
| the 200 media type | **validated**: `application/json` everywhere except `/rpc/v1/metrics` |
| shared error responses: `401`, `429` (+ `Retry-After`), `503 auth_not_configured`/`auth_unavailable`, `400`, `413`, `415`, `500` | **validated**: these are the dispatch's own refusals |
| 200 response bodies | **descriptive**: documented in this file; the node does not validate its output against a JSON Schema. Marked `x-gram-schema-coverage: descriptive` |
| POST request-body field shapes | **descriptive**: the handler reads the fields documented in section 8, but there is no server-side body schema; `POST /replace` is genuinely polymorphic and is described loosely on purpose |

Response shapes are deliberately not tightened into schemas the code does not enforce: the
contract allows additive fields without a version bump, and a schema that claimed more than the
node checks would be a worse lie than a loose one. A tool that reads only the JSON sees the same
statement in the document's `x-gram-spec.coverage` section. In particular the Prometheus text
body and the two `/replace` request forms are not modelled as precise JSON — they genuinely are
not JSON-shaped contracts the node validates.

### 13.2 The generated SDK

[`sdk/python/radix_sdk/generated_client.py`](../sdk/python/radix_sdk/generated_client.py) is
generated from the OpenAPI document:

```bash
python scripts/generate_rpc_sdk.py           # write the generated client
python scripts/generate_rpc_sdk.py --check   # fail if the committed module is stale
```

It contains **one method per route/method pair**, named from the document's `operationId`
(`get_status`, `get_blocks`, `post_send`, …). `limit` and `cursor` are typed keyword parameters
on the three paginated GETs; `GET /rpc/v1/metrics` returns `str` because its body is Prometheus
text; POST methods take the documented JSON object as a `Mapping`, because the schema does not
invent typed request fields the node does not enforce. The class subclasses the existing
`RadixClient`: the bearer token handling (including a callable token for rotation), the
cleartext-token refusal, TLS verification, typed errors, 429 retry with `Retry-After` and the
pagination plumbing are the hand-written transport the rest of the SDK already tests. Only the
route methods are generated, and the module adds no dependency.

```python
from radix_sdk import GeneratedRpcClient

client = GeneratedRpcClient("http://127.0.0.1:8642", token="...")
print(client.get_status()["height"])
page = client.get_blocks(limit=50)
while page["page"]["has_more"]:
    page = client.get_blocks(limit=50, cursor=page["page"]["next_cursor"])
```

The hand-written `RadixClient` remains the ergonomic client (parsed models and flow helpers);
`GeneratedRpcClient` is the contract-literal one, generated from the schema. Both speak this
`/rpc/v1` contract, and both use the same transport and token rules.

### 13.3 The drift gate

`tests/test_rpc_codegen.py` fails if any of the following becomes false:

1. the OpenAPI document covers every `(method, path)` pair in `RPC_V1_ROUTES` and no pair that
   is not in it, with the route table's auth, pagination, purpose and 200 media type matching;
2. the generated SDK has a method for every route/method pair, and its `GENERATED_METHODS`
   mapping equals the document's operations exactly;
3. regenerating either artifact is **byte-identical** — the test runs both generators with
   `--check`, and again with `--output` to a temporary file so it does not merely trust the
   scripts' own comparison.

The same module starts a real node and drives `/rpc/v1/status`, `/rpc/v1/blocks` with cursors,
the unauthenticated descriptor, a POST and the Prometheus route **through the generated
client**, so the generated SDK is proven to work rather than merely to exist.
