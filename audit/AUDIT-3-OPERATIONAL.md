# Audit 3 — operational security: node, p2p, wallet, storage, RPC

**Auditor:** independent operational-security audit (auditor-ops), not the author of the code.
**Target:** `radix_testnet/` (node, p2p, wallet, mnemonic, store, app, cli) of the post-quantum
private payment prototype at `C:\Radix`, plus `docs/KDF-REVIEW.md` and the deployment artefacts
that decide how the node is run.
**Method:** code reading plus live experiments: real nodes, real sockets, crafted p2p frames,
crafted HTTP requests, real proof verification with the built Rust verifier, restart/on-disk
inspection. Python 3.12.10, Windows. No source file was modified by this audit; the only file
written is this report.
**Not assume it works:** nothing below takes a docstring or a comment as evidence. Claims are
separated from verified behaviour; anything I could not demonstrate is marked **UNVERIFIED**.

---

## Snapshot note — the tree changed while this audit was running

Two other agents were working in the same checkout during the audit. `git` was not used (it was
forbidden), but file mtimes show that while this audit ran:

| file | last write (local, 2026-12-01) | changed during this audit? |
|---|---|---|
| `radix_testnet/p2p.py` | 2026-11-09 22:20 | no |
| `radix_testnet/node.py` | 2026-12-01 16:14 | no |
| `radix_testnet/app.py` | 2026-11-10 16:26 | no |
| `radix_testnet/cli.py` | 2026-11-10 15:30 | no |
| `radix_testnet/store.py` | 2026-12-01 22:25 | **yes** |
| `radix_testnet/wallet.py` | 2026-12-01 22:14 | **yes** |
| `radix_testnet/chain.py` | 2026-12-01 22:06 | **yes** |
| `radix_testnet/codec.py` | 2026-12-01 22:12 | **yes** |
| `radix_testnet/address.py` | 2026-12-01 22:13 | **new file** |

All findings in the *unchanged* files were verified against the file contents that exist now. The
findings in `wallet.py` / `chain.py` / `store.py` were re-verified against the contents at the
timestamps above, but those files were mid-edit: the fast suite was **8 failed / 934 passed /
1 xfailed** at ~21:44, and **7 failed** at ~22:19, concentrated in the coinbase-reward / maturity /
restart tests and traceable to the in-progress rewrite of reward-note identity. Those failures are
therefore **not reported as findings here** — they are a moving-target artefact, and the reward
identity work was still being changed as this report was written. The repository is not in a
settled, testable state; see "What I could not check".

---

## Summary table by severity

| Severity | Count | Finding ids |
|---|---:|---|
| CRITICAL | 1 | C-1 |
| HIGH | 4 | H-1, H-2, H-3, H-4 |
| MEDIUM | 5 | M-1, M-2, M-3, M-4, M-5 |
| LOW | 6 | L-1, L-2, L-3, L-4, L-5, L-6 |
| INFO | 3 | I-1, I-2, I-3 |
| **Total** | **19** | |

**Most serious finding:** **C-1** — the shipped Rust prover derives every proof's masks from a
*constant seed*, so all proofs it produces reuse the same mask/nonce stream; that is the classic
nonce-reuse failure that leaks witnesses (money-spending secrets). Exploitability is **UNVERIFIED**
and currently latent (the Rust tagged-proving seam is itself broken, see M-3), but the cause is
verified in code and the consequence would be loss of spending secrets.

---

## C-1. Rust prover is seeded with the constant 2026 for every proof — mask/nonce reuse

**Severity: CRITICAL** (impact if the unverified exploit is real) — labelled **UNVERIFIED** for exploitability, verified for cause.

**Where:**
`radix_testnet/rust_backend.py:220-227` (`prove_tagged(..., seed: int = 2026)`), `:245`
(`prove(keys, statement, secret, index, message, seed)`); `proof_rust/src/bin/prove_request.rs:67`
(`let seed: u64 = ... .unwrap_or(2026)`); `proof_rust/src/prover.rs:55-63` (`Rng::new(seed)` seeded
only by that value), `:163-207` (all masks and commitment randomness drawn from that `Rng` *before*
the message/transcript is absorbed), `:226` (`head(message, ...)` comes after the masks).
`radix_testnet/tagged.py:74-88`: the Python caller's `rng` parameter is simply **not passed** on the
Rust path.

**What is wrong.**
The Python prover derives its nonce/mask stream from `(secret, message, domain)` — a
deterministic-but-secret PRF (`radix_core/candidate_b/lattice/ring_signature.py:117-126`,
`csprng.derive_nonce`), which is the correct construction. The Rust prover does not: `prove()`
receives an `Rng` seeded only by the literal 2026, and every mask (`randomness`, `mask`,
`mask_prime`, `g_poly`) is drawn from it. Nothing about the secret or the message is mixed in
before the masks are sampled. Therefore **every proof made through the shipped Rust backend starts
from the same mask stream**. That is nonce reuse in a sigma-protocol: two accepted proofs that
consume the same mask prefixes give `z1 = y + c1·s`, `z2 = y + c2·s` and hence `s` component-wise
from `z1 − z2` over `c1 − c2`, and even a single proof's masks are reproducible by anyone who can
re-run `verify_request`'s prover with the same public seed and statement prefix. The seed is a
constant in public source, so this is not a secret nonce.

**Why it matters.** If the argument above holds, a party who can obtain two signatures produced by
the Rust backend (they are public on chain, and each account spends once but a node can pre-sign or
be double-requested) can recover the spending secret — i.e. lose the money and break anonymity. The
safe statement today is: *the shipped Rust prover ignores the CSPRNG and uses a fixed mask stream;
that is a design-level nonce-reuse defect.*

**Reproduction / evidence.**
- `radix_testnet/rust_backend.py:220-245` and `proof_rust/src/bin/prove_request.rs:67` show the
  constant; `prover.rs:163-207` show masks sampled before `head(message,...)` at `:226`.
- `radix_testnet/tagged.py:83-88` shows the caller's `rng` is dropped on the Rust path while
  `wallet.py:269-282` carefully constructs a `CipherRng` (and even comments that a predictable mask
  reveals the secret).
- Current reachability: the Rust *tagged* prover is itself broken (see M-3), so no proofs are
  emitted right now: `python -m pytest tests/test_testnet_rust_backend.py -q -k produces` →
  `RustProverError: prove failed: proof error: the secret does not open the claimed ring member`.
  This is why the finding is latent — it becomes live the moment that seam is fixed.

**Suggested fix.** Derive the Rust prover's RNG from `(secret, message, domain)` exactly as the
Python prover does (a hash-to-seed step in the Rust request, or pass a 32-byte seed computed by
`csprng.derive_nonce`), and remove the fixed `2026` default so a caller cannot accidentally get
it. Add a test that two proofs over different messages by the same key have **different** mask
prefixes. Do not "fix" it by seeding from Python's `random` (see M-3).

---

## H-1. p2p "authentication" is a shared password, not a peer identity: replayable, un-attributable, offline-crackable

**Severity: HIGH.**

**Where:** `radix_testnet/p2p.py:45-49` (`_mac`), `:52-65` (`send`), `:68-88` (`receive`),
`:142-210` (`Server`, specially `:190-210`); `radix_testnet/node.py:83-91` (one `secret` for the
whole node), `:224-240` (peer blocks logged as `source="peer"` with no address).

**What is wrong.**
Authentication is one symmetric HMAC-SHA256 key shared by every node. A message proves only "the
sender knows the shared password". Specifically, verified:

1. **No identity.** No message carries a sender key or node id. `hello`'s reply is
   `{type, height, work, tip, genesis, mac}` — no identity field. The node keeps no per-peer state,
   so it cannot say which peer sent anything; the block log line even hard-codes
   `source="peer"`. Any holder of the password — i.e. any compromised or malicious peer — can send
   any message as any other peer. There is no revocation short of rotating every node's secret.
2. **No replay protection.** The MAC covers the JSON body only: no direction, sender, recipient,
   session, nonce or timestamp. The very same bytes are accepted repeatedly, and accepted by a
   *different* node with the same password (`receive` has no replay cache; `Server` has no session).
3. **Direction/role is not bound either.** The server computes its reply with the same key and the
   same function, so a captured node-signed reply (or error) can be presented to a client as if it
   were the authentic answer to *its* request.
4. **The server signs errors for unauthenticated peers.** `Server._handle` catches the
   authentication failure and then `send(connection, reply, secret)` at `p2p.py:207-210` signs the
   error reply. An unauthenticated attacker therefore obtains valid node-signed messages (a small
   MAC oracle), and can replay them at a client.
5. **The password is offline-crackable at HMAC speed.** Nothing about the transport is encrypted;
   an on-path observer sees the plaintext JSON and its MAC and can test guesses offline. No salt,
   no KDF.

**Why it matters.** The docstrings/plan partially admit "peers are identified by shared secret"
(PLAN N-2 open). The operationally important consequence is worse than "not encrypted": with one
shared password there is no way to distinguish an honest peer from a compromised one, no way to
attribute a bad block, and a captured message is replayable across the "authenticated" network.
An on-path attacker can also make a client accept a replayed node-signed error/reply as the real
answer (denial/censorship of sync), without knowing the password. Chain-level validation still
stops the obvious state corruption (no unsigned transaction and no under-worked block get in — see
"Areas checked and found sound"), so this is an authentication/identity and availability failure,
not direct fund theft.

**Reproduction (raw sockets, in-process nodes).**
```
node = Node(data_dir=tmp, persist=False, faucet=funded_wallet)   # default: no RADIX_P2P_SECRET
node.secret = b"the shared LAN password"; srv = p2p.Server(node, port=0); port = srv.start()
req = {"type":"getpeers"}; body = dict(req); body["mac"] = p2p._mac(SECRET, req); raw = json...
raw(port, raw)                 -> {'type': 'peers', ...}
raw(port, raw)   (same bytes)  -> {'type': 'peers', ...}      # replay accepted
raw(port, raw)   (same bytes)  -> {'type': 'peers', ...}      # replay accepted again
# second, independent node with the same password:
raw(port2, raw)                -> {'type': 'peers', ...}      # not bound to an audience/session
raw(port, b'{"type":"nonsense"}')  -> {'type':'error', 'reason':'peer sent an unauthenticated
                                        message', 'mac': '<valid node signature>'}
# replay that captured node-signed error to a client:
p2p.Peer.parse("127.0.0.1:<fake>", secret=SECRET).call({"type":"hello"})
    -> PeerError: peer sent an unauthenticated message    # client treated the replay as authentic
# offline dictionary attack on the captured (plaintext) message + MAC:
for guess in candidates: p2p._mac(guess, {"type":"getpeers"}) == captured_mac
    -> recovered b"correct horse battery staple"; HMAC-SHA256 ~150,000 guesses/s/core here
```
The reply to an authenticated request is also deterministic (same MAC every time), which is
observable in the transcript.

**Suggested fix.** Replace the shared password with per-node asymmetric identities (ML-DSA / Ed25519
keypair, pinned or TOFU) and a challenge-response handshake; bind the transcript to
sender, recipient, direction, session id and a monotonic counter; use a per-direction key or an
explicit request nonce in replies; keep a bounded replay cache; **never** sign a reply to a peer
whose request failed authentication; record the peer identity in the audit log. Remove the
"shared secret" fallback or make the peer listener default-off. (PLAN N-2 and N-7 already propose
parts of this.)

---

## H-2. Any unauthenticated peer can burn ~100–200 ms of CPU per message and hold the global node lock; connections/threads are unlimited, and authentication happens only after reading up to 64 MB

**Severity: HIGH.**

**Where:** `radix_testnet/node.py:209-222` (`tx` path → `submit_raw` → `Chain.submit` →
`_check_spend` → verifier), `:673-684` (`submit_raw` takes `self.lock` around the verification),
`:90-91` (secret comes from `RADIX_P2P_SECRET`; unset ⇒ `self.secret is None` ⇒ no authentication);
`radix_testnet/p2p.py:68-73` (length limit is checked before the read, but the **whole payload is
read and JSON-parsed before the MAC is checked**), `:91-100` (chunks + join: ~2× the announced size
in memory), `:178-188` (thread per accepted connection, no cap), `:193` (120 s socket timeout,
trickle keeps it alive); `radix_testnet/app.py:100-108` and `radix_testnet/cli.py:201-206`
(peer listener on port **8643** by default); `radix_testnet/chain.py:597-612` (`_check_spend`:
cheap tag/anchor/balance checks, then the real 1024-member proof verification).

**What is wrong.**
`Server._handle` calls `receive(connection, secret)`; with no `RADIX_P2P_SECRET` (the default,
verified `node.secret is None`) every message is accepted without authentication. The `tx` branch
then parses a wire spend and runs the *real verifier*. The cheap pre-checks (tags not spent, anchor
equal to the current tip — which the attacker learns from an unauthenticated `hello`, spend
balanced, 1024 distinct ring indices) are all satisfiable by an attacker with a single valid
proof blob copied from any earlier transaction; changing one ring index makes verification run the
full 1024-member check and then fail. The verification happens **while holding the single
`node.lock`**, so the node's own mutation paths (mine/send/submit) are starved. Even with a shared
secret configured, the HMAC is checked only after the message has been fully read and parsed: an
unauthenticated peer can make the node read+parse up to `MAX_MESSAGE = 64 MiB` per connection, with
unbounded concurrent connections/threads.

Block messages are ordered correctly (`append` checks limits → height/link/target/PoW → only then
verifies transactions), so the expensive-before-PoW hole is specific to the `tx` relay path.

**Why it matters.** Cheap, trivially scriptable remote denial of service against a node whose peer
port is on by default. The lock coupling turns "some CPU burn" into "wallet/GUI actions stall".
The node also fails to distinguish an attacker from a peer at the transport level (H-1), so no
banning/rate limiting is possible as designed. DEPLOY.md already admits the *HTTP* API is
unauthenticated and a "trivial loop is a denial of service"; the measured peer-port version is the
same class and is not the documented deployment case (`p2p_server` is enabled by default in
`app.py`, not only in an explicitly exposed deployment).

**Reproduction (default config, no secret, real Rust verifier).**
```
node = Node(persist=False)                      # node.secret is None
srv = p2p.Server(node, port=0); port = srv.start()
payload = wire spend with anchor = protocol-genesis tip (obtainable from unauth "hello"),
          input_values = outputs + fee (balanced), tags unspent, 1024 distinct ring indices,
          signatures = a real 22,528-byte proof blob copied from an earlier tx
# 6 distinct variants (one output value shifted ±k to change the tx id):
each reply: {"type":"error","reason":"the ring signature does not verify"}
wall times: 219, 208, 216, 185, 181, 249 ms   -- exactly 1 full verify per message, 1.26 s CPU total
node.lock.acquire(blocking=False) while a verify is in flight -> False   (held across verification)
3 attacker connections for 5.6 s: 28 messages delivered, 17 verifications;
  POST /api/mine (takes node.lock) latency 0.290/0.294/0.324 s
  GET  /api/status (no lock)       latency 0.049/0.109/0.080 s
# unauthenticated, with a secret set: 20 MiB JSON body read+parsed then rejected in 0.06 s
# 60 silent half-open peer connections -> 62 threads in the node process, still accepting more
```
True cost on other hardware: `prover.py:87-96` documents ~110 ms + ~50 ms process start (Rust) and
20–38 s (Python); the point is that it is per attacker message and linear in messages.

**Suggested fix.** Default-deny: do not start the peer listener unless explicitly enabled and
authenticated; require the authenticated handshake *before* reading a body; cap pre-auth frames
(e.g. 4 KiB), cap concurrent connections and per-peer message rate, add a global verification
budget/semaphore and a small proof-of-work or relay fee for `tx`; do the expensive verification
outside the one `node.lock` (snapshot the anchor/pool first) so a peer cannot stall the wallet.
Consider dropping unauthenticated `tx` relay entirely.

---

## H-3. Every fresh node's wallet is the protocol genesis wallet — a publicly derivable phrase, identical on all nodes, and it receives all mining rewards

**Severity: HIGH.**

**Where:** `radix_testnet/node.py:125-170` (`_load_or_create_wallet`; creation path `:159-170`
uses `P.genesis_wallet(params)` and writes its phrase to `wallet.mnemonic`);
`radix_testnet/params.py:63` (`GENESIS_SEED = b"radix-testnet-genesis-v1"`), `:66-76`
(`genesis_seed()` respects `RADIX_GENESIS_SEED`), `:79-95` (`genesis_phrase()`), `:98-110`
(`genesis_wallet()`); `radix_testnet/app.py:112-119` and `radix_testnet/cli.py:61-65`
(the "NEW WALLET … the only backup" banner); `radix_testnet/node.py:624-625`
(`mine()` pays the node's own `faucet.accounts[0]`); `deploy/install-node.sh` and
`deploy/radix-node.service` (neither sets `RADIX_GENESIS_SEED`).

**What is wrong.**
On first run with no `wallet.mnemonic`, the node does **not** generate a wallet: it installs the
protocol genesis wallet, whose phrase is `genesis_phrase()` — a deterministic function of a seed
committed in the repository. Two independent fresh nodes therefore have the *same* wallet, and
anyone who can read the repository can derive the same spending keys. Because the genesis
allocation is deliberately burned (`params.py:148-159`, `burned_key`), this is not theft of the
premine; but the node's *mining rewards* are paid to that same deterministic wallet
(`Chain.mine` sets `miner_key = self.faucet.accounts[0].public` when unset), and docs/GENESIS.md
itself says coins now enter only through mining rewards. So all testnet coins a node earns are
spendable by any reader of the repo. `RADIX_GENESIS_SEED` is the documented override, but the
shipped deployment artefacts do not set it, and the first-run banner tells the operator the phrase
is a secret backup — which is false for the default path.

**Why it matters.** Direct loss of the node's funds (testnet units) and of wallet privacy; the
operator is misled about the one thing the banner is supposed to get right. It also makes any
"restore your wallet" workflow meaningless in the default configuration.

**Reproduction.**
```
a = Node(data_dir=tmp/"a", persist=True)      # fresh
b = Node(data_dir=tmp/"b", persist=True)      # fresh, independent
a.faucet.fingerprint == b.faucet.fingerprint == "4c55eb13"     # same wallet
a.faucet.phrase == "tribe peace caution … catalog"             # in (tmp/a/wallet.mnemonic)
P.genesis_phrase() == a.faucet.phrase                          # derived from public constants
Wallet.from_mnemonic(P.genesis_phrase(), P.parameters()).fingerprint == "4c55eb13"
# attacker now holds exactly the node's spending keys: all account addresses match
grep -n RADIX_GENESIS_SEED deploy/* packaging/*   -> no hits
```
(The genesis block hash observed was `6945c9d5bb28ca1f…`, matching the burn recorded in PLAN.md;
the burn is sound — the leak is the reward-receiving wallet.)

**Suggested fix.** Fail closed for real use: if `RADIX_GENESIS_SEED` is not set, either refuse to
start with a persisted chain or generate a random wallet and make that an explicit, versioned
decision (the genesis allocation is consensus, the *node wallet* need not be); do not print
"NEW WALLET / only backup" for a deterministic phrase. Make the deployment unit set
`Environment=RADIX_GENESIS_SEED=…` from a root-owned secret, or document that default deployments
have a public wallet in the same breath as the "no security claim" banner.

---

## H-4. The HTTP RPC has no authentication and no CSRF protection — any web page the operator visits can invoke state-changing endpoints (fund-moving endpoint currently broken, but the protection is absent); bodies, connections and timeouts are unbounded

**Severity: HIGH** (latent CRITICAL: HTTP `/api/send` is the wallet's spending endpoint; it fails
today only because of the independent bug M-3).

**Where:** `radix_testnet/node.py:748-788` (`do_POST`), `:708-746` (`do_GET`), `:791-797`
(`make_server`/`ThreadingHTTPServer`); no Origin/Host check, no token, no `Content-Type`
requirement; `:750` trusts `Content-Length` (negative ⇒ `rfile.read(-1)` reads to EOF), `:752`
reads the whole body with no cap; `:757-761` `/api/send`, `:762-763` `/api/mine`, `:764-765`
`/api/tx`, `:766-776` address book, `:777-780` settings.

**What is wrong.**
- No authentication or anti-CSRF mechanism of any kind. A malicious web page the operator visits
  can POST to `http://127.0.0.1:8642/api/send` with `Content-Type: text/plain` (a CORS-**simple**
  request — no preflight) and a JSON body; the server ignores the content type and parses it. The
  response is unreadable cross-origin, but the side effect happens. Verified that
  `POST /api/settings` and `/api/addressbook` with `Origin: http://evil.example` and
  `Content-Type: text/plain` return `200` and change state, and that the `/api/send` route is
  reached with the same request shape. Today `/api/send` crashes before signing (M-3), so a page
  cannot actually move funds **in this snapshot**; the moment that crash is fixed, CSRF against
  the spend endpoint is CRITICAL. `/api/mine` (any cross-origin page can force-mining) and
  `/api/addressbook`/`/api/settings` writes are already exploitable.
- No Host-header validation, so DNS-rebinding lets a web page both call and read the API.
- No request-body limit: a 20 MiB body to an unknown path was accepted and read (fast, because the
  server is fast — the allocation is still user-controlled); `Content-Length: -1` makes the server
  read until EOF.
- `ThreadingHTTPServer` spawns one thread per connection with no socket timeout: 40 half-open
  requests (valid headers, promised body never sent) held 40 server threads; there is no cap, so a
  local or LAN attacker can exhaust the process.
- These are partially documented in DEPLOY.md ("no authentication … no rate limiting"); what is
  not documented is that the browser the GUI *requires* the operator to open (`app.py:130-131`) is
  itself an attack vehicle against the locally bound API.

**Reproduction.**
```
# cross-origin state change, no preflight (Content-Type: text/plain, Origin: evil)
POST /api/settings    {"auto_open_browser": false}                 -> 200 {"settings": {...}}
POST /api/addressbook {"name":"evil","address":"rtx1attacker"}     -> 200, address book changed
POST /api/mine        {}                                           -> handler reached (400 nothing to mine)
POST /api/send        {"to":"rtx1…","amount":…,"fee":…}            -> 500 'CipherRng' … (see M-3)
POST /api/nope with a 20 MiB body                                  -> 404 after reading all of it
40 held half-open requests                                         -> 42 threads; still serving
path traversal attempts /../../radix_testnet/node.py etc.          -> all 404 (routes are fixed)
```

**Suggested fix.** Bind to loopback only by default (already) *plus* a per-session random bearer
token passed in the URL fragment and required on every mutating call; validate `Origin`/`Host`
(and reject any `Origin` other than the GUI's); require `Content-Type: application/json` (which
forces a preflight) for all POSTs; cap body size, set socket timeouts, cap connections and worker
threads; make `/api/send` require an explicit user gesture token (GUI-generated nonce). Consider a
Unix-domain socket or an authenticated pipe instead of TCP for the local GUI in a real product.

---

## M-1. The node lock does not cover persistence: peer block accept applies the block under the lock, then serialises the chain outside it — verified `RuntimeError` and memory/disk divergence

**Severity: MEDIUM.**

**Where:** `radix_testnet/node.py:224-240` (`handle_p2p("block")`: `with self.lock: chain.append(...)`
then `self._persist()` at `:237`, outside the lock); `:430-433` (`_persist` → `store.save_chain`);
`:318-383` (`sync_from` mutates `self.chain` and calls `_persist()` with no lock at `:362-363`,
`:380-382`); `radix_testnet/store.py:214-262` (`chain_to_dict` iterates live `chain.outputs`,
`chain.immature`, `chain.treasury`, `chain.mempool` — dicts a concurrent append mutates).

**What is wrong.**
`Node.mine` and `submit_raw` persist *inside* the lock, but the peer `block` path does not. Two
overlapping peer-block handlers (or a peer block plus a concurrent `sync_from`) can therefore
serialise the chain while another thread is mutating it. A failed persist leaves the block applied
in memory while the caller is told it failed, and the on-disk state lags the in-memory ledger until
the next successful save; a crash/restart in that window loses the accepted block.

**Reproduction (instrumentation only widens the window; the missing lock is structural).**
```
# chain with 200 notes; two threads each run exactly what handle_p2p("block") does:
thread A: with node.lock: node.chain.append(block1); node._persist()   # 2 ms/note serialisation
thread B:            (50 ms later) ... same with block2 ...
Result: RuntimeError: dictionary changed size during iteration   (raised inside A's _persist)
```
Also observed on the same harness: both persists forced to fail ⇒ in-memory height 2, on-disk
height 0 (accepted blocks vs persisted ledger divergence). An earlier real-disk run with 800
outputs, 24 concurrent handler threads and a concurrent saver thread did not hit the window (it is
a race), but the code path is unconditional.

**Suggested fix.** Serialise snapshots under the same lock (or a dedicated writer lock held from
"append committed" through "state written"); make `_persist` take a consistent snapshot object and
write it outside the lock; take the lock (or a compare-and-swap on chain identity) around the
`sync_from` chain swap; have `handle_p2p` report the block as accepted only after the durable write
(or explicitly decouple "accepted in memory, will persist" from the peer-visible verdict).

---

## M-2. The recovery phrase is printed to stdout, which the shipped systemd unit persists to the journal; the "0600" phrase file is unenforced on Windows and `wallet --restore` never sets it

**Severity: MEDIUM.**

**Where:** `radix_testnet/app.py:113-118` and `radix_testnet/cli.py:61-65` (print the phrase on first
run); `deploy/radix-node.service:43` (`StandardOutput=journal`, `StandardError=journal`);
`deploy/install-node.sh:79-89` (greps `journalctl` to re-print the phrase);
`radix_testnet/node.py:163-169` (phrase written with `path.write_bytes`, then `os.chmod(0600)`
inside a `try` that swallows `OSError` on Windows); `radix_testnet/cli.py:149-152` (`wallet
--restore` writes the phrase with the default umask and no chmod at all);
`radix_testnet/node.py:32-34` (comment states the phrase is a secret stored 0600).

**What is wrong.**
The only wallet secret is written in plaintext (by design, documented in KDF-REVIEW.md), but two
operational mistakes leak it further:
1. The first-run banner prints the phrase to stdout; in the shipped deployment that stdout is the
   systemd journal. `install-node.sh` then reads the phrase back out of the journal, and it stays
   there for the journal retention period (and any user with journal read access, or any log
   shipper). Verified by running the CLI in a fresh directory: `NEW WALLET` and the exact phrase
   appeared on stdout.
2. On Windows `os.chmod` is a no-op: a freshly created `wallet.mnemonic` reported mode `0o666`
   (verified via `os.stat`). On Linux the node sets 0600, but `wallet --restore` does not — a
   restored phrase can be left world-readable depending on umask, and the write is not atomic
   (`write_bytes` can truncate the only backup of a phrase on a crash).

**Reproduction.**
```
python -u -m radix_testnet.cli --data-dir <tmp> node --port 0 --p2p-port -1
  stdout: "NEW WALLET - write these words down, they are the only backup:"
          "    tribe peace caution … catalog"
  <tmp>/wallet.mnemonic contains the same phrase
os.stat("<tmp>/wallet.mnemonic").st_mode & 0o777  -> 0o666   (Windows; chmod(0600) is skipped)
radix-node.service:43  StandardOutput=journal
install-node.sh:82-85  grep -A1 "NEW WALLET" <(journalctl …)
node.log contains no phrase (verified) — the leak is stdout→journal, not the application log
```

**Suggested fix.** Never print a secret to stdout on a service; print one-time bootstrap material
to a 0600 file or require the operator to set the phrase explicitly; redirect the unit's stdout to
a file with 0600 or disable the banner for systemd; set `RADIX_GENESIS_SEED` at install time so the
default phrase is not a public constant; write the phrase atomically (`store.atomic_write`) with
0600 in both the create and restore paths; on Windows set an explicit ACL for the data directory
and document that mode bits do not apply.

---

## M-3. The wallet cannot spend at all through any shipped path: `build_spend` passes a `CipherRng` to `ring_for`, which needs `shuffle`; and the default Rust backend cannot produce a tagged proof

**Severity: MEDIUM** (availability of the core function; also a trap that invites a dangerous fix).

**Where:** `radix_testnet/wallet.py:267-282` (`generator = rng or csprng.fresh()`;
`indices = chain.ring_for(source.public, generator)` then passed as the proof `rng`), 
`radix_testnet/chain.py:590-597` (`ring_for` calls `rng.shuffle(others)`);
`radix_testnet/rust_backend.py:220-246` (`prove_tagged` → `prove(...)`); default backend
`radix_testnet/app.py:71-76` and `radix_testnet/cli.py:189-193` (`--backend` default `"rust"`);
`deploy/radix-node.service:14-16` uses `--backend python`.

**What is wrong.**
1. `csprng.CipherRng` implements `getrandbits/randrange/randint/random/sample_bytes` but **not**
   `shuffle`. `Wallet.build_spend` defaults its RNG to `csprng.fresh()` and hands it to
   `chain.ring_for`, which calls `rng.shuffle`. Every `Node.send` therefore dies with
   `AttributeError: 'CipherRng' object has no attribute 'shuffle'` before a proof is even built.
   Verified on the current tree: `Node.send(...)` traceback
   `wallet.py:270 → chain.py:597`; earlier the HTTP endpoint returned `500 {"error": "'CipherRng'
   object has no attribute 'shuffle'"}`. The CLI `send` and GUI Send button share this path.
2. The default backend (`rust`) cannot produce a *tagged* proof at all on the current tree:
   `python -m pytest tests/test_testnet_rust_backend.py -q -k "produces or tagged_spend_built"` →
   both fail in 8.25 s with `RustProverError: prove failed: proof error: the secret does not open
   the claimed ring member`. These are `pytest.mark.slow` tests, so the fast suite does not see
   them (a pattern this repository has been bitten by before — docs/GENESIS.md records a defect
   hidden by slow-marked tests).
3. The tests that *do* build spends pass `random.Random` in (e.g.
   `tests/test_testnet_end_to_end.py:36`, `wallet.build_spend(..., rng)`), i.e. MT19937, which the
   wallet's own comments call out as unfit for key material. A fix that copies the test pattern
   would make the proof masks predictable — the same class of failure as C-1, and it would hide
   the missing CSPRNG the wallet was designed around.

**Why it matters.** The prototype's headline capability (a private payment) cannot be exercised
by an operator at all in this snapshot; a user cannot tell whether the wallet is broken, the
backend is missing, or the transaction was rejected. A careless fix would silently degrade the
zero-knowledge property. (If the intent is that only the Python backend is shippable — the systemd
unit uses it — then `build_spend` still crashes there, so the unit is broken too.)

**Reproduction.**
```
node = Node(chain=<chain funded 100000>, faucet=<wallet>, persist=False)
node.send(valid_rtx1_address, 1, 1)
  AttributeError: 'CipherRng' object has no attribute 'shuffle'   (wallet.py:270 → chain.py:597)
python -m pytest tests/test_testnet_rust_backend.py -q -k "produces_a_proof or tagged_spend_built"
  2 failed: "the secret does not open the claimed ring member"
```

**Suggested fix.** Make `CipherRng` expose a `shuffle` (or make `ring_for` take a dedicated
decoy-selection RNG that is allowed to be public — ring indices are public in the wire format
anyway) and keep a separate cryptographic nonce stream for the masks; fix the Rust tagged-statement
seam; add a fast, non-slow end-to-end "build a spend and submit it" smoke test using a stub
verifier so this cannot regress silently; add `pytest -m slow` to CI.

---

## M-4. If the checkpoint path is ever used, it replays blocks with `_apply` only — bypassing PoW, target, link and state-root checks — and runs before the finality check

**Severity: MEDIUM (latent; UNVERIFIED reachability).**

**Where:** `radix_testnet/checkpoint.py:124-138` (`replay_from` calls `chain._apply(...)` directly,
checking only heights); `radix_testnet/node.py:385-405` (`_replay_from_checkpoint`) and
`:360-369` (`sync_from` uses it **before** `check_finality`); `:407-414` (`refresh_checkpoint`);
`radix_testnet/checkpoint.py:93-121` (`restore` pads `chain.blocks` with `None` up to the tip).

**What is wrong.** `Chain.append` is bypassed in the checkpoint replay: `_apply` does not verify
`previous` linkage, target, PoW, timestamp, state root, or that the first replayed block builds on
the checkpoint tip. If `_checkpoint` is non-empty and the peer's chain agrees at the checkpoint
height, `sync_from` adopts the result without the finality check. The persisted-restore path also
leaves `None` placeholders in `chain.blocks`, so `cumulative_work()` (used by `hello`) would crash
on such a chain.

**Reachability.** **UNVERIFIED** as an attack: the shipped node never calls `refresh_checkpoint`
(grep shows only its definition and tests; `discover`/`discover_all` are likewise test-only), so
`_checkpoint` stays `None` and the vulnerable branch is dead code today. I could not demonstrate
remote exploitation; I did not modify the source to wire it up. If a future "checkpointed sync"
toggle is added, this becomes a consensus bypass (accept blocks with no work) and should be fixed
first.

**Suggested fix.** Route replayed blocks through `Chain.append` (or an equivalent explicit
validator) and run `check_finality` before any adoption; make `restore` reject a block list
containing `None` for anything that needs history; add a test that a checkpointed sync rejects a
block with bad PoW.

---

## M-5. Other lock gaps: `sync_from` swaps the chain unlocked, and `peers` / `seen_txs` / address book / settings / wallet scan are mutated or read without the node lock

**Severity: MEDIUM.**

**Where:** `radix_testnet/node.py:96`, `:209-222`, `:614`, `:681` (`seen_txs`); `:244-296`
(`discover`/`discover_all` append to `self.peers`); `:318-383` (`sync_from` replaces `self.chain`
at `:362`/`:380`); `:416-428` (`broadcast_block` iterates `self.peers`); `:436-454` (`accounts()`
calls `Wallet.scan` over live `chain.outputs` without the lock); `:456-483` (`history()` iterates
live `chain.blocks` and `chain.mempool` without the lock); `:766-780` (address book/settings
read-modify-write per thread).

**What is wrong.** The one `node.lock` is described as the single-writer guarantee (PLAN P0-6), but
several fields it should cover are mutated outside it. Concretely: a peer block (taken under the
lock in `handle_p2p`) can run concurrently with `accounts()`/`history()` iterating `chain.outputs`/
`mempool`, raising `RuntimeError: dictionary changed size during iteration` → HTTP 500; two
`tx` relay threads can both pass the `seen_txs` check and both submit, or both `discover` calls
corrupt/interleave the peer list; `sync_from` can replace `self.chain` between a `mine()`'s append
and its persist, losing that block from the adopted chain/response. The settings/addressbook
stores are read-modify-write per request with no lock, so concurrent requests can lose one update.

**Why it matters.** MEDIUM defence-in-depth: no direct fund loss demonstrated, but it is a
reliability/consistency boundary the project explicitly claims to have closed, and it converts
remote peer traffic into local HTTP 500s and possible lost updates.

**Suggested fix.** One writer lock for chain + wallet view; copy-on-read snapshots for
`accounts()`/`history()`/`status()`; take the lock (or a dedicated metadata lock) around
`sync_from` adoption and around peer/seen-tx/address-book updates; document which fields the lock
covers.

---

## L-1. `atomic_write` fsyncs the file but not the parent directory (POSIX rename durability)

**Severity: LOW.** `radix_testnet/store.py:149-164`. The content is written to `mkstemp`, fsynced,
and `os.replace`d onto the target — good for torn writes — but the containing directory is never
fsynced, so on a power loss the rename may not be durable on POSIX filesystems even though the
temporary file data is. A `chain.json` from before the last save can reappear while blocks the peer
was told were accepted are gone. `SIGKILL`/crash can also leave `.tmp-*` files in the data
directory (no startup cleanup; they are tiny but not pruned). Suggested fix: open the parent
directory and `os.fsync` it after `os.replace` (POSIX), and delete stale `.tmp-*` files at startup.

## L-2. `seen_txs` is unbounded and is populated *before* verification

**Severity: LOW.** `radix_testnet/node.py:96`, `:209-222`, `:614`, `:681`. Every distinct relayed
payload adds a 64-hex-character key that is never removed, so an unauthenticated peer (H-2) can grow
the set forever at ~64 bytes per message; a key added for a payload that fails verification or
admission stays, and a valid transaction whose key was pre-added would be silently answered
`ok known` without ever being submitted. The dedupe cache should be a bounded LRU, keyed after
admission and only for accepted transactions.

## L-3. `getpeers`/`discover` are unauthenticated, accept peer strings verbatim, and are never called by the shipped app

**Severity: LOW.** `radix_testnet/node.py:201-207` (unauthenticated peer-list disclosure),
`:244-296` (adds arbitrary `host:port` strings from the peer's reply to `self.peers`; later
`broadcast_block` at `:416-428` will dial them), plus `p2p.Peer.parse` (`p2p.py:112-118`) which
validates only the shape. A peer can therefore turn a node into a port-scanner/SSRF probe and grow
its peer list without bound. In the shipped node `discover`/`discover_all` have no caller (only
tests), so this is latent; suggested fix: authenticate `getpeers`, validate/limit the returned
list, and add a configured-allowlist for dialing.

## L-4. `/api/settings` merges arbitrary JSON and `/api/addressbook` accepts an unbounded address; both are persisted

**Severity: LOW.** `radix_testnet/node.py:766-780`. `self.node.settings.update(payload)` accepts
any JSON (including huge strings/objects) and writes it to `settings.json`; nothing in the node
reads settings, so the endpoint exists only to write a file. `addressbook` truncates `name` to 40
chars but stores `address` verbatim with no length limit and no duplicate/identity check. With no
authentication (H-4) both are unauthenticated write primitives for disk growth/junk. Suggested fix:
validate against known keys, bound sizes, require the same CSRF token as the rest of the API.

## L-5. Read endpoints build unbounded result sets; `history()` slices only after building every entry

**Severity: LOW.** `radix_testnet/node.py:456-483` (`history()` walks every block and every tx to
build a list and only then slices to 50), `:576-586` (`/api/blocks` returns the whole chain),
`:519-574` (`/api/status` calls `total_supply`, which walks `treasury`). There is no pagination and
no limit parameter, so the cost per unauthenticated request grows linearly with chain size. On a
testnet this is small; on anything longer it is a cheap local CPU amplifier. Suggested fix:
paginate/limit at the source, cache the supply totals.

## L-6. `getchain` returns the entire chain unauthenticated; replies larger than `MAX_MESSAGE` can never be served

**Severity: LOW.** `radix_testnet/node.py:194-199` serves every block serialised under the lock;
`p2p.py:52-65` builds the whole reply JSON in memory and rejects >64 MiB only at send time. Two
effects: an unauthenticated peer can repeatedly pull the full chain (bandwidth/CPU amplification,
information disclosure of all transaction data), and a chain whose serialised form exceeds 64 MiB
can never be synced (sync permanently fails with "message too large" from the client's point of
view). Suggested fix: chunked sync, authentication for `getchain`, a sane per-frame limit.

---

## I-1. KDF review: sound for the stated threat model, but it protects nothing at rest and the salt is global

**Severity: INFO** (area checked and found sound, with one documentation correction).

What I checked and verified: `radix_testnet/mnemonic.py:352-367` — PBKDF2-HMAC-SHA256, 600,000
iterations, 32-byte output, salt `"radix/wallet/" + version`. On this machine one derivation cost
**0.287 s** (3-run average), consistent with the 243 ms recorded in docs/KDF-REVIEW.md. Word
encoding is the standard BIP-39 English list with a SHA-256 checksum, and
`Wallet.from_mnemonic` validates the checksum (`M.to_entropy`) before deriving, so a mistyped
phrase is rejected rather than opening a different wallet. Generated phrases come from
`secrets.token_bytes` (128-bit), so the phrase space is not brute-forceable at any KDF cost.
`same_wallet` uses `hmac.compare_digest`. `SEED_ITERATIONS` is pinned by tests. The helper
`bip39_seed` exists only for interoperability and is not the wallet derivation.
Conclusion: for a random 128-bit phrase the iteration count is adequate and the version-in-salt
choice does what it claims. Notes, not findings: (a) the salt is a *global* constant, so there is
no per-wallet salt — harmless for random phrases, but it removes the cross-wallet precomputation
argument entirely; (b) because `wallet.mnemonic` is plaintext (M-2), the KDF protects no at-rest
secret at all — docs/KDF-REVIEW.md's "protects a stolen file" phrasing overstates what the work
factor buys in this deployment; (c) the document's "can run an offline dictionary attack …
~4 guesses/s/core" is the *right* kind of caveat, and it matters only if an operator imports a
human-chosen phrase (the CLI does validate that an imported phrase is a valid BIP-39 phrase, so a
weak *phrase* cannot be silently imported — only a phrase the attacker somehow knows).

## I-2. The checkout was being modified during this audit; suite status is not a stable signal

**Severity: INFO.** See the snapshot note above. Files changed while the audit ran:
`store.py` 22:25, `wallet.py` 22:14, `chain.py` 22:06, `codec.py` 22:12, new `address.py` 22:13.
Fast suite (`python -m pytest -q -m "not slow"`) at ~21:44: **8 failed, 934 passed, 1 xfailed**;
the failures were `test_testnet_integrity.py::test_an_immature_reward_still_matures_after_a_restart`,
`test_testnet_node.py::test_a_submitted_transaction_can_be_mined_and_appears_in_history`,
`test_testnet_node.py::test_state_survives_a_restart`,
`test_testnet_rewards.py::{test_a_block_pays_its_coinbase_recipient,
test_a_reward_is_not_in_the_ring_pool_before_maturity,
test_maturity_is_counted_in_blocks_not_wall_time,
test_the_same_key_cannot_accumulate_two_rewards}`, and
`test_testnet_state_root.py::test_restarting_and_replaying_preserves_the_state_root`.
At ~22:19 (after `chain.py`/`store.py` edits) 7 of those still failed. This is the in-progress
reward-note-identity work (two rewards to one key and amount collided); it is being changed as I
write and is **not** reported as a finding here — but the repository at this moment is not green,
and the audit's conclusions on wallet/storage should be re-checked once that change settles. The
files on which H-1, H-2, H-3, H-4, M-2, L-1..L-6 are based (`p2p.py`, `node.py`, `app.py`,
`cli.py`, `mnemonic.py`, `params.py`) were not modified during the audit.

## I-3. `/api/status` hardcodes the modulus

**Severity: INFO.** `radix_testnet/node.py:569` returns `"q": 4294966337` as a literal while the
rest of the parameters come from `P.parameters()`. It matches today; it will silently lie if the
parameters ever change (and this repository has changed parameters before). Read the value from
the parameters object.

---

## Areas checked and found sound (with what was checked)

- **Peer *content* authenticity is enforced even when transport identity is not.** A peer cannot
  inject a transaction that was never signed: the `tx` path goes `spend_from_wire → Chain.submit →
  _check_spend → prover.verify_tagged` (`node.py:209-222`, `chain.py:597-612`), and a peer cannot
  inject an event block without PoW: `handle_p2p("block")` calls
  `chain.append(verify_transactions=True)` (`node.py:233`) and `append` checks version, limits,
  height, previous link, target, PoW, timestamp and state root before applying
  (`chain.py:889-940`). Block limits are checked *before* PoW/verification (good ordering); I
  verified the `tx` path is the unprotected exception (H-2) and that a crafted tx with a real proof
  blob but a changed ring fails verification after doing the full work.
- **No secret is returned by the HTTP API or written to the application log.** I requested
  `/api/status`, `/api/blocks`, `/api/mempool`, `/api/accounts`, `/api/history`, `/api/addressbook`,
  `/api/settings` and inspected `node.log`: the phrase, seed, private keys, masks and tags are not
  present; `status` exposes only the fingerprint, the public faucet address and the *filename*
  `wallet.mnemonic` (`node.py:519-574`). The leak paths are stdout/journal (M-2), not the API.
- **No path traversal in the HTTP server.** Every GET route is a fixed literal; `/api/qr*` only
  reads the query string; the only file read is `static/index.html`. `/../../radix_testnet/node.py`,
  `/api/../node.py`, `/static/../node.py` and `%2e%2e` variants all returned 404.
- **p2p framing is sane.** The 4-byte length is checked against `MAX_MESSAGE` *before* the body is
  read (`p2p.py:68-73`), malformed JSON and typeless messages are rejected, one message per
  connection is the protocol (no long-lived state machine to deadlock), and the server survives
  malformed messages (`tests/test_testnet_p2p.py`); the weakness is the size of the limit and the
  fact that the check happens before authentication, not the framing itself.
- **Verification failures do not crash the server:** `Server._handle` and `handle_p2p` catch
  exceptions per message (`p2p.py:190-210`, `node.py:219-221`, `:234-236`), and I confirmed
  malformed/forged messages got an error reply and the listener kept answering.
- **Crash-atomic file replacement (content):** `atomic_write` writes a temp file, fsyncs, and
  `os.replace`s (`store.py:149-164`); the migration write-back is atomic and idempotent
  (`store.py:319-341`). The durability caveat is L-1; the lock caveat is M-1.
- **Genesis allocation is genuinely unspendable.** `params.py:113-159` derives the allocation key
  by SHAKE256 hash-to-key with no corresponding secret; the code and `docs/GENESIS.md` agree, and
  the spent-premine concern is closed. (The wallet issue in H-3 is about mining rewards, not the
  premine.)
- **The Python prover's nonce derivation is the correct pattern.** `ring_signature.py:117-163`
  derives masks from `(secret, message, domain)` via `csprng.derive_nonce` with length-prefixed
  framing, and separate domains for tagged vs untagged signatures; the problem is that the Rust
  backend bypasses it (C-1).
- **Wallet key derivation from the seed uses a CSPRNG**, not `random.Random`
  (`wallet.py:43-55`), and account publics are derived once per account index — no key reuse from
  the seed across accounts.

---

## What I could not check

1. **Whether the C-1 mask-reuse is actually exploitable**, and how easily. That needs the
   sigma-protocol extraction implemented against the real proof/verifier (a crypto-audit job); I
   verified the cause (constant seed, masks before the transcript) and the impact argument, not a
   working key-recovery. Labelled UNVERIFIED.
2. **A settled snapshot of `chain.py` / `wallet.py` / `store.py` / `codec.py` / `address.py`.**
   Another agent was editing them throughout (mtimes above), so the reward/maturity/restart
   behaviour and the full fast suite could not be assessed as a fixed target; the suite was red at
   both of my snapshots (I-2). The two slow Rust-backend tests I did run fail (M-3).
3. **POSIX/macOS deployment behaviour** (file modes, systemd journal access, atomicity under
   `rename` without directory fsync, `StateDirectoryMode=0700`). This host is Windows; the
   relevant code was reviewed, and Windows file mode was measured (`0o666`), but the Linux claims
   in DEPLOY.md were not exercised.
4. **Real memory-exhaustion / OOM limits**: I measured thread counts (42 after 40 held connections,
   62 after 60 peer connections) and that a 20 MiB body is accepted pre-auth, but I did not drive
   the process to exhaustion (shared machine, two other agents working); no cgroup/RSS measurement.
5. **A real browser CSRF proof / DNS rebinding.** I reproduced the equivalent raw HTTP requests
   with `Origin: http://evil.example` and `Content-Type: text/plain` (the exact shape a
   no-preflight `fetch` sends) and confirmed the state changes; I did not drive an actual browser or
   a rebinding attack.
6. **Two packaged installers / two real machines over a LAN.** All p2p tests were two `Node`
   objects over real sockets in one process; discovery/sync are not wired into the shipped CLI
   anyway (L-3, M-4). `RADIX_GENESIS_SEED`-set deployments were not exercised (H-3's mitigation
   path is reasoned from code).
7. **The slow test suite, GUI JavaScript, the Android app, and packaging.** The GUI's JS was not
   reviewed beyond confirming it polls the unauthenticated `/api/*` endpoints; the Android client
   and the `dist/`/`build/` artifacts were not in scope.
8. **Replay of state-changing peer messages to a node whose chain state makes them valid** (e.g.
   replaying a captured `block` to a lagging node). The *structural* replayability is verified (H-1,
   same bytes accepted repeatedly and across nodes) and content validation limits the damage; I did
   not construct the "meaningful" replay itself, so its worst case is reasoned, not demonstrated.
9. **Impact of the checkpoint path (M-4)** — the branch is unreachable in the shipped node because
   nothing calls `refresh_checkpoint`; reaching it would require a source change or a test harness,
   which this audit was not allowed to make.
