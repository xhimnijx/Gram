# Transport encryption (PLAN N-3)

**Status: implemented, tested, not independently audited.** This note records the
claim precisely, the wire format, the nonce and associated-data rules, what the version bump
invalidates, what a passive observer still learns, and the limits. The code is
`radix_testnet/p2p.py`; the property tests are
`tests/test_testnet_transport_encryption.py` with parser/fuzz coverage in
`tests/test_io_fuzz.py`.

> **N-10 update: the CURRENT protocol version is 5, not 4.** The transport described below is
> unchanged byte-for-byte from the N-3 version-4 design (frame format, AES-256-GCM, hybrid
> handshake, nonce/AAD rules); PLAN N-10 bumped the version *number* because it replaced the
> chain-catch-up messages, and with the number every domain separator moved to `v5`. So: read
> "protocol 4" below as "the transport design up to and including protocol 4", and
> `p2p.PROTOCOL_VERSION` as **5** today. What the v5 bump invalidates (v1-v4 peers refused by
> number) is stated in `docs/N-10-SYNC.md`; the frames, handshake shape and limits here are
> current.

## The gap this closes

Protocol 3 authenticated every post-handshake frame with an HMAC but sent the whole JSON body
in cleartext. The module docstring said so explicitly ("Not encrypted... adding an AEAD to the
frame is a separate decision"), so this was a documented gap, not a hidden bug. A passive
observer on the path could read every block, transaction and mempool message a node relayed,
including which message kind each one was.

The same message captured from a protocol-3 session looked like this (length prefix, then
plaintext JSON):

```
b'\x00\x00\x00;{"type":"p2p.getchain","note":"the-quick-brown-fox-marke'
```

Protocol 4 seals the same message into this (length prefix, cleartext sequence number, then
AES-256-GCM ciphertext and tag; the ciphertext bytes differ per session because the keys do):

```
b'\x00\x00\x00S\x00\x00\x00\x00\x00\x00\x00\x01\xa0e:\xa6\xb0\n\xa23\xeb7\xc8(\xee\x1bj\x02...'
```

83 bytes of payload = 8-byte sequence + 59-byte plaintext + 16-byte tag. `the-quick-brown-fox`
and `p2p.getchain` do not appear anywhere in the frame.

## What protocol 4 does

Handshake frames stay cleartext JSON: they carry only public keys, nonces and signatures, and
they are what creates the session. Everything after the handshake is a session frame:

```
+--------------------------+----------------------------+-------------------------------+
| 4-byte BE length L       | 8-byte BE sequence number  | (L - 8) bytes                 |
|                          | (starts at 1, +1 per frame)| AES-256-GCM ciphertext + tag  |
+--------------------------+----------------------------+-------------------------------+
```

The length prefix counts the sequence field and the ciphertext, so the framing is still
readable and a peer can still find frame boundaries. The plaintext is the UTF-8 JSON body --
the **whole** body, including its `type`. A session frame costs 24 bytes more than the v3
frame (8-byte sequence + 16-byte tag). `HANDSHAKE_MAX` and `MAX_MESSAGE` are unchanged.

### Cipher choice: AES-256-GCM

- It is the AEAD with the widest independent review and NIST standardisation (SP 800-38D), with
  a 128-bit key and a 128-bit tag.
- The platforms this prototype targets accelerate it in hardware (AES-NI on x86-64, ARMv8
  crypto extensions), so confidentiality is cheap enough to be the default.
- ChaCha20-Poly1305 is the better choice where AES has no hardware support, but this codebase
  already uses AES-256-GCM for note-hint sealing (`radix_testnet/stealth.py`). One cipher, one
  dependency, one set of timing assumptions.

### Nonce rule

The 12-byte AES-GCM nonce is the **12-byte big-endian encoding of the frame's sequence
number** (the 8-byte counter zero-extended). Uniqueness under a key is structural, not
probabilistic:

- each session key is derived per connection and per direction (fresh X25519 and ML-KEM-768
  ephemerals on every connection; HKDF info labels `c2s` / `s2c`), so a key is never reused
  across sessions or shared between directions;
- the counter starts at 1 and increases by exactly one for every frame;
- the receiver refuses any frame whose sequence number is not exactly the next one.

Nothing is random, so there is no collision probability to bound. A repeated nonce would be a
counter bug. The counter is 64-bit: a connection would have to send 2^64 frames to wrap, and
the receiver never accepts a sequence it has already consumed.

### Associated data: sequence + session

```
AAD = "radix/p2p/frame/v4\x00" || transcript || sequence_number (8-byte BE)
```

`transcript` is the SHA-256 that both Ed25519 handshake signatures cover, so the ciphertext is
cryptographically bound to the session -- and through the transcript to both peer identities,
both ephemeral keys, both nonces and both ML-KEM values. Binding the sequence number means the
cleartext counter in the frame header cannot be modified without failing the tag.

The replay rules that follow:

- **Same-session replay:** the sequence check happens *before* any decryption and refuses the
  frame. The connection is dropped.
- **Cross-session replay or reflection:** the tag check fails (different key and different
  AAD), and no plaintext is released. A wrong key and a wrong session cannot be distinguished
  by the receiver -- both are "authentication failed", which is the useful answer.
- **Truncation / tampering:** the tag fails; a frame shorter than the 24-byte overhead is
  refused from its length alone.
- **Old protocol-3 frames:** cleartext JSON always starts with `{`, which a real v4 frame's
  first sequence byte can never be (that would be a sequence number near 2^63). They are
  refused with an explicit "cleartext JSON frame / v3 refused" reason instead of being fed to
  the AEAD verifier and reported as a generic tag failure.

### One authentication path

The v3 `mac` field is gone, and so are `_frame_mac` / `_canonical`. The AEAD tag is the only
authentication check on a session frame, so there are not two authentication paths that could
disagree. `encode_frame` / `read_frame` are now strictly the handshake codec (cleartext JSON);
a session frame is produced only by `Session.seal` and consumed only by `Session.receive`.

### Refusals after the handshake

A refusal before the handshake is deliberately unsigned cleartext JSON (the peer has not yet
proved anything; this node never signs an error for a stranger). A refusal **after** a session
exists is encrypted under that session like any other frame (`Session.send_refusal`). It is
still raised as an error, never handed to business code as if it were a peer's authentic
answer.

## The version bump: protocol 3 -> 4 (historical), and 4 -> 5 (N-10)

This section records the N-3 bump 3 -> 4. **PLAN N-10 then bumped 4 -> 5 for the sync
redesign**, with the same rule and the separators moved to `v5`; the text below is kept as the
N-3 record, so substitute v5 for v4 if you are matching it against current code.

`p2p.PROTOCOL_VERSION` was 4 for N-3 (5 today) and every domain separator (transcript tag,
client/server auth labels, HKDF info strings, frame AAD tag) was bumped to v4, so no v3
signature, transcript or key could be reinterpreted as v4. The v5 bump did the same again with
all separators moved to v5.

The handshake refuses any other protocol version **by number, before parsing a session frame or
signing anything**:

> the peer speaks p2p protocol 3; this node speaks protocol 4. There is no downgrade path:
> v1 and v2 (the classical X25519-only handshake) and v3 (authenticated but unencrypted
> frames) are refused; upgrade both nodes.

What is invalidated:

- **v1 and v2** (the retired shared-password transport and the classical X25519-only
  handshake) were already refused and still are.
- **v3** (authenticated, unencrypted frames with an HMAC) is refused by number; a v3 session
  cannot be continued across the upgrade and both nodes must be upgraded together.
- **Tooling that read v3 session frames directly** (JSON after the handshake) no longer sees
  JSON. `encode_frame` / `read_frame` must not be used for post-handshake traffic.
- **What survives:** the length-prefix framing, `HANDSHAKE_MAX`, `MAX_MESSAGE`, the handshake's
  shape, node keys and allowlists, and every on-disk format. The chain protocol is unaffected.

## What a passive observer can and cannot learn

Cannot learn: message bodies (blocks, transactions, mempool messages, sync replies), message
types, or anything derived from them. The confidentiality is a hybrid secret: the AEAD keys
come from HKDF over `X25519_shared || ML-KEM_shared` salted with the signed transcript, so
recorded traffic is unreadable unless **both** X25519 and ML-KEM-768 fall (the same C-14
post-quantum property the authentication has).

Can still learn: that two addresses are talking, when, in which direction, how many frames,
and **the exact byte length of every frame** -- and therefore roughly what is flowing (a block
is much larger than a `hello`). The handshake is cleartext and reveals the peers' public node
keys, ephemeral keys and ML-KEM material: those are public by design, but they make the
connection attributable to identities. This is confidentiality, not traffic-analysis
resistance.

## What this is not, and remaining limits

- **Not TLS and not Noise.** It is a hand-rolled use of standard primitives: AES-256-GCM,
  HKDF-SHA256, X25519, ML-KEM-768, Ed25519. The composition has not been independently
  audited. The framing is deliberately small enough to review, but "small and reviewed by its
  author" is not "audited".
- **No padding / no traffic-analysis resistance.** Frame sizes and timing leak; there is no
  cover traffic and no fixed-size padding (the payload cap and the sync messages are too
  variable for that to be a small change).
- **No rekeying.** Session keys live exactly as long as one connection; connections here are
  request/response and short-lived. A long-lived streaming session would need a rekey rule,
  which this protocol does not have.
- **Strict in-order only.** A reordered frame is refused (the connection is dropped), not
  buffered. That is deliberate: the protocol is request/response over one socket, so there is
  no legitimate reordering to tolerate.
- **Not note-level or end-to-end encryption.** This protects the transport between two
  directly-connected nodes. It does not change what is stored on chain, and it does not hide
  traffic from a node you are connected to -- it hides it from observers on the wire.
- **Other documents lag.** `docs/RUNBOOKS.md`, `docs/DEPLOY-DRIFT.md` and `docs/PAPER.md`
  were written against protocol 3 (or the earlier shared-secret transport) and still contain
  statements such as "the transport is not encrypted". They were rehearsal snapshots, left
  unedited rather than silently reworded; re-run the operational rehearsal before trusting
  their quoted output. `docs/CONSENSUS.md` section 7 was updated.

## Evidence

`python -m pytest -q -n 0 tests/test_testnet_transport_encryption.py` (9 tests):

| Property | Test |
|---|---|
| a passive observer cannot read a body or its type, and the bytes are not the plaintext frame | `test_a_passive_observer_cannot_read_a_message_or_even_its_type` |
| the two directions use different keys (same message, same sequence, different bytes) | `test_the_two_directions_use_different_keys` |
| a captured frame is refused in a different session, on the same node and a second node | `test_a_frame_captured_from_one_session_is_refused_in_another` |
| a captured frame is refused when reflected into the other direction | `test_a_frame_captured_from_one_direction_is_refused_in_the_other` |
| a captured frame replayed within the same session is refused | `test_a_frame_captured_within_a_session_is_refused_when_replayed` |
| a protocol-3 cleartext frame cannot be injected into a v4 session | `test_a_cleartext_v3_frame_cannot_be_injected_into_a_v4_session` |
| honest exchange still works in both directions | `test_an_honest_exchange_works_in_both_directions` |
| two real nodes still sync end to end over the encrypted transport | `test_two_nodes_still_sync_over_the_encrypted_transport` |
| protocol 3 is refused by name at both ends | `test_protocol_3_is_refused_by_name_at_both_ends` |

`tests/test_io_fuzz.py` additionally exercises the framed parser against crafted encrypted
frames: a tampered tag, another key, another session's transcript, an altered cleartext
sequence number, an out-of-range sequence number, a cleartext frame, and a refusal frame that
must be raised rather than returned. The same file's handshake tables now pin that protocol 3
is refused like protocol 2.

The N-3 done-when ("a passive observer cannot read or replay traffic, demonstrated by test")
is demonstrated for the claims in this document. It is not a claim of formal verification.
