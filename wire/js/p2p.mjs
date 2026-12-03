// An independent implementation of the Radix testnet p2p wire protocol, version 5.
//
// WRITTEN FROM `docs/WIRE-PROTOCOL.md`, NOT FROM `radix_testnet/p2p.py`: this file is the
// second implementation the spec is tested against. It imports nothing from the Python
// repository and uses only `node:crypto` + `node:net` (Node >= 24 for the FIPS 203 ML-KEM
// primitives and the X25519/Ed25519/AES-GCM/HKDF the platform has had for longer).
//
// If this file and the spec disagree, the spec is wrong -- or the spec is right and this is a
// bug the conformance/interop tests catch. Either way it must be fixed in the spec first.
//
// Scope: the whole client side of the protocol (handshake, AEAD session frames, all message
// envelopes) plus the building blocks a server would need. Block/transaction *payload* rules
// are consensus rules (docs/CONSENSUS-SPEC.md); this module moves them, it does not validate
// them.

import crypto from 'node:crypto';
import net from 'node:net';
import { promisify } from 'node:util';

const { generateKeyPairSync, createPublicKey, createPrivateKey, createCipheriv,
        createDecipheriv, diffieHellman, hkdfSync, sign, verify } = crypto;
const mlkemEncapsulate = promisify(crypto.encapsulate);
const mlkemDecapsulate = promisify(crypto.decapsulate);

// ------------------------------------------------------------------ constants

export const PROTOCOL_VERSION = 5;
export const HYBRID_KEX = 'x25519-mlkem768';

//: 4-byte big-endian frame length prefix (excludes itself).
export const LENGTH_BYTES = 4;
export const MAX_MESSAGE = 64 * 1024 * 1024;
export const HANDSHAKE_MAX = 8 * 1024;

//: Session-frame cleartext sequence number and AES-GCM tag.
export const SEQUENCE_BYTES = 8;
export const AEAD_NONCE_BYTES = 12;
export const AEAD_TAG_BYTES = 16;
export const AEAD_KEY_BYTES = 32;
export const FRAME_OVERHEAD = SEQUENCE_BYTES + AEAD_TAG_BYTES;

export const ED25519_PUBLIC_BYTES = 32;
export const ED25519_SIGNATURE_BYTES = 64;
export const X25519_PUBLIC_BYTES = 32;
export const NONCE_BYTES = 32;
export const MLKEM_PUBLIC_BYTES = 1184;
export const MLKEM_CIPHERTEXT_BYTES = 1088;
export const MLKEM_SHARED_SECRET_BYTES = 32;
export const X25519_SHARED_SECRET_BYTES = 32;
export const HYBRID_SHARED_SECRET_BYTES = 64;

//: The six versioned domain separators. Every one ends in the protocol version, so bytes made
//: by one version cannot be reinterpreted by another.
const NUL = Buffer.from([0]);
export const LABELS = Object.freeze({
  transcript: Buffer.concat([Buffer.from('radix/p2p/transcript/v5', 'ascii'), NUL]),
  clientAuth: Buffer.concat([Buffer.from('radix/p2p/client-auth/v5', 'ascii'), NUL]),
  serverAuth: Buffer.concat([Buffer.from('radix/p2p/server-auth/v5', 'ascii'), NUL]),
  c2s: Buffer.from('radix/p2p/c2s/v5', 'ascii'),
  s2c: Buffer.from('radix/p2p/s2c/v5', 'ascii'),
  frameAad: Buffer.concat([Buffer.from('radix/p2p/frame/v5', 'ascii'), NUL]),
});

//: Gossip / inventory limits (protocol constants, not node policy).
export const INVENTORY_HASH_BYTES = 32;
export const INV_MAX_BLOCKS = 64;
export const INV_MAX_TXS = 256;
export const GETDATA_MAX_BLOCKS = 64;
export const GETDATA_MAX_TXS = 128;
export const GETDATA_MAX_BYTES = 4 * 1024 * 1024;
export const MEMPOOL_SYNC_MAX = 256;

//: Chain-sync limits.
export const SYNC_HEADER_MAX = 256;
export const SYNC_MAX_HEADERS = 1_000_000;
export const SYNC_MAX_HEADER_BATCHES = Math.floor(SYNC_MAX_HEADERS / SYNC_HEADER_MAX) + 2;
export const SYNC_MAX_BODY_ROUNDS = Math.floor(SYNC_MAX_HEADERS / GETDATA_MAX_BLOCKS) + 64;
export const SYNC_TIMEOUT = 60.0;
export const GETCHAIN_MAX_BLOCKS = 256;
export const GETCHAIN_MAX_BYTES = 512 * 1024;
export const CHECKPOINT_MAX_BYTES = 8 * 1024 * 1024;
export const GOSSIP_TIMEOUT = 10.0;
export const GOSSIP_VERIFY_TIMEOUT = 120.0;

//: Largest encoded coinbase a `headers` decoder accepts (consensus rule is empty or 2048).
export const MAX_HEADER_COINBASE_BYTES = 4096;

//: DER prefixes for raw-key import/export. The protocol carries raw keys; `node:crypto`
//: speaks DER, so the fixed RSA-style SPKI/PKCS8 wrappers are the adapter.
const SPKI = {
  ed25519: Buffer.from('302a300506032b6570032100', 'hex'),
  x25519: Buffer.from('302a300506032b656e032100', 'hex'),
  mlkem768: Buffer.from('308204b2300b0609608648016503040402038204a100', 'hex'),
};
const PKCS8 = {
  ed25519: Buffer.from('302e020100300506032b657004220420', 'hex'),
  x25519: Buffer.from('302e020100300506032b656e04220420', 'hex'),
};

// --------------------------------------------------------------------- errors

/** A peer was unreachable or sent something this implementation refuses. */
export class PeerError extends Error {}

/** The peer closed the connection at a frame boundary. */
export class PeerGone extends PeerError {}

// ---------------------------------------------------------------- byte helpers

export function hex(buffer) {
  return Buffer.from(buffer).toString('hex');
}

export function unhex(text, what = 'hex string') {
  if (typeof text !== 'string') throw new PeerError(`${what} is not a hex string`);
  if (text.length % 2 !== 0) throw new PeerError(`${what} has an odd number of hex characters`);
  const buffer = Buffer.from(text, 'hex');
  if (hex(buffer) !== text.toLowerCase()) throw new PeerError(`${what} is not lowercase hex`);
  return buffer;
}

export function u16be(value) {
  const out = Buffer.alloc(2);
  out.writeUInt16BE(value);
  return out;
}

export function u32be(value) {
  const out = Buffer.alloc(4);
  out.writeUInt32BE(value);
  return out;
}

export function u64be(value) {
  const out = Buffer.alloc(8);
  out.writeBigUInt64BE(BigInt(value));
  return out;
}

export function readU32be(buffer, offset = 0) {
  return buffer.readUInt32BE(offset);
}

export function readU64be(buffer, offset = 0) {
  return buffer.readBigUInt64BE(offset);
}

/** The handshake transcript's field framing: 2-byte big-endian length, then bytes. */
function lengthPrefixed(part) {
  if (part.length > 0xffff) throw new PeerError('handshake field is too long');
  return Buffer.concat([u16be(part.length), part]);
}

/** Concatenate the fixed-length fields of a handshake. */
export function hybridSharedSecret(x25519Shared, mlkemShared) {
  if (x25519Shared.length !== X25519_SHARED_SECRET_BYTES
      || mlkemShared.length !== MLKEM_SHARED_SECRET_BYTES) {
    throw new PeerError('the hybrid key exchange produced a malformed shared secret');
  }
  return Buffer.concat([x25519Shared, mlkemShared]);
}

// ------------------------------------------------------------- handshake math

/**
 * The SHA-256 both handshake signatures cover.
 *
 * `SHA-256(transcript_label || u16(len(part)) || part ... )` over:
 * "radix-p2p/<version>", kex suite, client identity, server identity, client ephemeral,
 * server ephemeral, client nonce, server nonce, client ML-KEM public key, server ML-KEM
 * ciphertext -- in that order. Lengths are 2-byte big-endian.
 */
export function handshakeTranscript({
  clientIdentity, serverIdentity, clientEphemeral, serverEphemeral,
  clientNonce, serverNonce, clientMlkemPublic, serverMlkemCiphertext,
}) {
  const parts = [
    Buffer.from(`radix-p2p/${PROTOCOL_VERSION}`, 'ascii'),
    Buffer.from(HYBRID_KEX, 'ascii'),
    clientIdentity,
    serverIdentity,
    clientEphemeral,
    serverEphemeral,
    clientNonce,
    serverNonce,
    clientMlkemPublic,
    serverMlkemCiphertext,
  ];
  const hasher = crypto.createHash('sha256');
  hasher.update(LABELS.transcript);
  for (const part of parts) hasher.update(lengthPrefixed(part));
  return hasher.digest();
}

/** What the client signs: its role label over the shared transcript. */
export function clientAuthMessage(transcript) {
  return Buffer.concat([LABELS.clientAuth, transcript]);
}

/** What the server signs: its role label over the shared transcript. */
export function serverAuthMessage(transcript) {
  return Buffer.concat([LABELS.serverAuth, transcript]);
}

/**
 * HKDF-SHA256(salt=transcript, IKM=X25519 secret || ML-KEM secret), 32 bytes per direction.
 * `info` is `radix/p2p/c2s/v5` for client->server and `radix/p2p/s2c/v5` for server->client.
 */
export function sessionKeys(shared, transcript) {
  if (shared.length !== HYBRID_SHARED_SECRET_BYTES) {
    throw new PeerError(`the hybrid secret is ${shared.length} bytes, not 64`);
  }
  const derive = (info) => Buffer.from(hkdfSync('sha256', shared, transcript, info, 32));
  return { clientToServer: derive(LABELS.c2s), serverToClient: derive(LABELS.s2c) };
}

// ------------------------------------------------------------------ AEAD rules

/** The 12-byte AES-GCM nonce: the 8-byte sequence number, zero-extended (12-byte BE). */
export function frameNonce(sequence) {
  const value = BigInt(sequence);
  if (value <= 0n || value > 0xffffffffffffffffn) {
    throw new PeerError(`frame sequence number ${value} is out of range`);
  }
  const nonce = Buffer.alloc(AEAD_NONCE_BYTES);
  nonce.writeBigUInt64BE(value, AEAD_NONCE_BYTES - SEQUENCE_BYTES);
  return nonce;
}

/** The AEAD associated data: frame label || transcript || 8-byte big-endian sequence. */
export function frameAad(transcript, sequence) {
  return Buffer.concat([LABELS.frameAad, transcript, u64be(sequence)]);
}

/** The JSON bytes of a session body. The body is a JSON object with a string `type`. */
export function encodeBody(message, limit = MAX_MESSAGE - FRAME_OVERHEAD) {
  if (message === null || typeof message !== 'object' || Array.isArray(message)) {
    throw new PeerError('a peer message must be a JSON object');
  }
  if (typeof message.type !== 'string') throw new PeerError('a peer message must have a string type');
  const encoded = Buffer.from(JSON.stringify(message), 'utf8');
  if (encoded.length > limit) throw new PeerError(`message too large: ${encoded.length} bytes`);
  return encoded;
}

export function decodeBody(payload) {
  let message;
  try {
    message = JSON.parse(payload.toString('utf8'));
  } catch (error) {
    throw new PeerError(`peer sent malformed JSON: ${error.message}`);
  }
  if (message === null || typeof message !== 'object' || Array.isArray(message)
      || typeof message.type !== 'string') {
    throw new PeerError('peer sent a message with no type');
  }
  return message;
}

/** One encrypted session frame: length | sequence | ciphertext+tag. */
export function sealFrame(key, transcript, sequence, message) {
  if (key.length !== AEAD_KEY_BYTES) throw new PeerError('an AES-256-GCM key is 32 bytes');
  if (sequence === undefined) throw new PeerError('a frame needs a sequence number');
  const plaintext = encodeBody(message, MAX_MESSAGE - FRAME_OVERHEAD);
  const cipher = createCipheriv('aes-256-gcm', key, frameNonce(sequence));
  cipher.setAAD(frameAad(transcript, sequence));
  const ciphertext = Buffer.concat([cipher.update(plaintext), cipher.final(), cipher.getAuthTag()]);
  const payload = Buffer.concat([u64be(sequence), ciphertext]);
  return Buffer.concat([u32be(payload.length), payload]);
}

//: Frame inspection outcomes used by the conformance checker (mirroring Session.receive).
export const REJECT = Object.freeze({
  SHORT: 'short',
  CLEARTEXT: 'cleartext',
  SEQUENCE: 'sequence',
  AUTHENTICATION: 'authentication',
});

/**
 * Apply the receiver's checks to one raw session payload (everything after the 4-byte length
 * prefix) in the documented order: too short, cleartext JSON (v1-v3 frame), wrong sequence,
 * failed authentication. Returns `{ sequence, frame }` or throws a PeerError whose
 * `reject` property names the failed rule.
 */
export function openSessionPayload(payload, { key, transcript, expectedSequence }) {
  const fail = (kind, message) => {
    const error = new PeerError(message);
    error.reject = kind;
    throw error;
  };
  if (payload.length < FRAME_OVERHEAD) {
    fail(REJECT.SHORT, `the peer sent a ${payload.length}-byte frame: a protocol v5 session `
      + `frame needs at least ${FRAME_OVERHEAD} bytes`);
  }
  if (payload[0] === 0x7b) {
    fail(REJECT.CLEARTEXT, 'the peer sent a cleartext JSON frame: protocol v1-v3 session frames '
      + 'are unencrypted and refused by a v5 node');
  }
  const sequence = readU64be(payload, 0);
  if (sequence !== BigInt(expectedSequence)) {
    fail(REJECT.SEQUENCE, `refusing a replayed or reordered frame: sequence ${sequence} arrived `
      + `where ${BigInt(expectedSequence)} was expected`);
  }
  let frame;
  try {
    frame = openFrame(key, transcript, sequence, payload.subarray(SEQUENCE_BYTES));
  } catch (error) {
    fail(REJECT.AUTHENTICATION, error.message);
  }
  return { sequence, frame };
}

/** Verify and decrypt one session frame payload (sequence already stripped from `ciphertext`). */
export function openFrame(key, transcript, sequence, ciphertext) {
  if (ciphertext.length < AEAD_TAG_BYTES) {
    throw new PeerError('the peer sent a session frame shorter than the AES-GCM tag');
  }
  const body = ciphertext.subarray(0, ciphertext.length - AEAD_TAG_BYTES);
  const tag = ciphertext.subarray(ciphertext.length - AEAD_TAG_BYTES);
  const decipher = createDecipheriv('aes-256-gcm', key, frameNonce(sequence));
  decipher.setAAD(frameAad(transcript, sequence));
  decipher.setAuthTag(tag);
  let plaintext;
  try {
    plaintext = Buffer.concat([decipher.update(body), decipher.final()]);
  } catch {
    throw new PeerError(
      'message authentication failed: this frame was not produced by this session\'s peer '
      + '(a replay from another session or direction, a forgery, or a v1-v4 frame)');
  }
  return decodeBody(plaintext);
}

// ------------------------------------------------------- cleartext frame codec

/** A pre-session frame: 4-byte length + UTF-8 JSON. */
export function encodeClearFrame(message, limit = MAX_MESSAGE) {
  const payload = Buffer.from(JSON.stringify(message), 'utf8');
  if (payload.length > limit) throw new PeerError(`message too large: ${payload.length} bytes`);
  return Buffer.concat([u32be(payload.length), payload]);
}

export function decodeClearFrame(payload) {
  return decodeBody(payload);
}

// ------------------------------------------------------------- socket reader

/** Buffered, exact reads from a TCP socket. One instance per connection. */
export class Reader {
  constructor(socket, timeoutMs = 30_000) {
    this.socket = socket;
    this.buffer = Buffer.alloc(0);
    this.waiters = [];
    this.error = null;
    this.ended = false;
    this.timeoutMs = timeoutMs;
    this.timer = null;
    this.arm();
    socket.on('data', (chunk) => { this.buffer = Buffer.concat([this.buffer, chunk]); this.pump(); });
    socket.on('end', () => { this.ended = true; this.pump(); });
    socket.on('error', (error) => { this.error = error; this.pump(); });
    socket.on('close', () => { this.ended = true; this.pump(); });
  }

  arm() {
    if (this.timer) clearTimeout(this.timer);
    this.timer = setTimeout(() => {
      this.error = new PeerError(`the peer did not answer within ${this.timeoutMs} ms`);
      this.pump();
    }, this.timeoutMs);
  }

  pump() {
    while (this.waiters.length) {
      const waiter = this.waiters[0];
      if (this.buffer.length >= waiter.count) {
        const out = this.buffer.subarray(0, waiter.count);
        this.buffer = this.buffer.subarray(waiter.count);
        this.waiters.shift();
        this.arm();
        waiter.resolve(out);
      } else if (this.error) {
        this.waiters.shift();
        waiter.reject(this.error);
      } else if (this.ended) {
        this.waiters.shift();
        waiter.reject(new PeerGone('peer closed the connection'));
      } else {
        break;
      }
    }
  }

  read(count) {
    if (count === 0) return Promise.resolve(Buffer.alloc(0));
    if (this.buffer.length >= count) {
      const out = this.buffer.subarray(0, count);
      this.buffer = this.buffer.subarray(count);
      return Promise.resolve(out);
    }
    return new Promise((resolve, reject) => {
      this.waiters.push({ count, resolve, reject });
      this.pump();
    });
  }

  close() {
    if (this.timer) clearTimeout(this.timer);
    this.socket.destroy();
  }
}

/** Read one length-prefixed payload, refusing an absurd advertised length before reading it. */
export async function readPayload(reader, limit = MAX_MESSAGE) {
  const header = await reader.read(LENGTH_BYTES);
  const length = readU32be(header);
  if (length > limit) throw new PeerError(`peer announced an absurd message: ${length} bytes`);
  return reader.read(length);
}

export async function readClearFrame(reader, limit = MAX_MESSAGE) {
  return decodeClearFrame(await readPayload(reader, limit));
}

// --------------------------------------------------------------- key helpers

export function generateIdentity() {
  const { publicKey, privateKey } = generateKeyPairSync('ed25519');
  return { publicKey: publicKey.export({ format: 'der', type: 'spki' }).subarray(-ED25519_PUBLIC_BYTES),
           privateKey };
}

/** Deterministic identity from a 32-byte Ed25519 seed (test/tooling use). */
export function identityFromSeed(seed) {
  if (seed.length !== 32) throw new PeerError('an Ed25519 seed is 32 bytes');
  const privateKey = createPrivateKey({ key: Buffer.concat([PKCS8.ed25519, seed]), format: 'der', type: 'pkcs8' });
  const publicKey = createPublicKey(privateKey).export({ format: 'der', type: 'spki' })
    .subarray(-ED25519_PUBLIC_BYTES);
  return { publicKey, privateKey };
}

export function generateX25519() {
  const { publicKey, privateKey } = generateKeyPairSync('x25519');
  return { publicKey: publicKey.export({ format: 'der', type: 'spki' }).subarray(-X25519_PUBLIC_BYTES),
           privateKey };
}

export function x25519FromSeed(seed) {
  if (seed.length !== 32) throw new PeerError('an X25519 seed is 32 bytes');
  const privateKey = createPrivateKey({ key: Buffer.concat([PKCS8.x25519, seed]), format: 'der', type: 'pkcs8' });
  const publicKey = createPublicKey(privateKey).export({ format: 'der', type: 'spki' })
    .subarray(-X25519_PUBLIC_BYTES);
  return { publicKey, privateKey };
}

export function x25519Shared(privateKey, peerPublic) {
  const peer = createPublicKey({ key: Buffer.concat([SPKI.x25519, peerPublic]), format: 'der', type: 'spki' });
  return diffieHellman({ privateKey, publicKey: peer });
}

export function generateMlkem() {
  const { publicKey, privateKey } = generateKeyPairSync('ml-kem-768');
  return { publicKey: publicKey.export({ format: 'der', type: 'spki' })
             .subarray(-MLKEM_PUBLIC_BYTES), privateKey };
}

export function ed25519Sign(privateKey, message) {
  return sign(null, message, privateKey);
}

export function ed25519Verify(publicKey, signature, message) {
  try {
    const key = createPublicKey({ key: Buffer.concat([SPKI.ed25519, publicKey]), format: 'der', type: 'spki' });
    return verify(null, message, key, signature);
  } catch {
    return false;
  }
}

// ---------------------------------------------------------- inventory helpers

/**
 * Decode one bounded list of 32-byte names from `inv`, `getdata` or `mempool`.
 * Missing/null fields decode as an empty list; the order is preserved and duplicates are kept.
 */
export function decodeInventory(message, field, limit) {
  let value = message[field] ?? [];
  if (value === null) value = [];
  if (!Array.isArray(value)) {
    throw new PeerError(`the peer sent ${JSON.stringify(field)} as ${typeof value}, not a list`);
  }
  if (value.length > limit) {
    throw new PeerError(`the peer sent ${value.length} entries in ${JSON.stringify(field)}, `
      + `over the limit of ${limit} per message`);
  }
  return value.map((item, position) => {
    if (typeof item !== 'string') {
      throw new PeerError(`entry ${position} of ${JSON.stringify(field)} is not a hex string`);
    }
    let raw;
    try {
      raw = unhex(item);
    } catch {
      throw new PeerError(`entry ${position} of ${JSON.stringify(field)} is not hex`);
    }
    if (raw.length !== INVENTORY_HASH_BYTES) {
      throw new PeerError(`entry ${position} of ${JSON.stringify(field)} is ${raw.length} `
        + `bytes, not ${INVENTORY_HASH_BYTES}`);
    }
    return raw;
  });
}

/** The wire form of an id list: lowercase hex, one 32-byte name per entry. */
export function encodeInventory(items) {
  return items.map((item) => (typeof item === 'string' ? item : hex(item)));
}

// ------------------------------------------------------- chain-sync headers

const HEADER_FIELDS = Object.freeze([
  'version', 'height', 'previous', 'anchor', 'nonce', 'timestamp', 'target', 'coinbase',
  'transaction_root', 'state_root',
]);

function headerInteger(wire, name, width) {
  const value = wire[name];
  if (typeof value === 'boolean' || typeof value !== 'number' || !Number.isInteger(value)) {
    throw new PeerError(`header field ${JSON.stringify(name)} is ${typeof value}, not an integer`);
  }
  if (value < 0 || !Number.isFinite(value)) {
    throw new PeerError(`header field ${JSON.stringify(name)} is out of range`);
  }
  const big = BigInt(value);
  if (big >= (1n << BigInt(8 * width))) {
    throw new PeerError(`header field ${JSON.stringify(name)} is outside the ${width}-byte range`);
  }
  return big;
}

function headerBytes(wire, name, length) {
  const value = wire[name];
  if (typeof value !== 'string') {
    throw new PeerError(`header field ${JSON.stringify(name)} is not a hex string`);
  }
  let raw;
  try {
    raw = unhex(value);
  } catch {
    throw new PeerError(`header field ${JSON.stringify(name)} is not hex`);
  }
  if (raw.length !== length) {
    throw new PeerError(`header field ${JSON.stringify(name)} is ${raw.length} bytes, not ${length}`);
  }
  return raw;
}

/**
 * Decode one header wire object into typed fields. Integers larger than 2^53 are returned as
 * BigInt, because `height`/`nonce`/`timestamp`/`target` are u64 and a JS number would round.
 */
export function decodeHeader(wire) {
  if (wire === null || typeof wire !== 'object' || Array.isArray(wire)) {
    throw new PeerError('the header is not a JSON object');
  }
  const coinbaseText = wire.coinbase ?? '';
  if (typeof coinbaseText !== 'string') {
    throw new PeerError('header field "coinbase" is not a hex string');
  }
  let coinbase;
  try {
    coinbase = unhex(coinbaseText);
  } catch {
    throw new PeerError('header field "coinbase" is not hex');
  }
  if (coinbase.length > MAX_HEADER_COINBASE_BYTES) {
    throw new PeerError(`header field "coinbase" is ${coinbase.length} bytes, over the limit `
      + `of ${MAX_HEADER_COINBASE_BYTES}`);
  }
  const stateRoot = wire.state_root ? headerBytes(wire, 'state_root', 32) : Buffer.alloc(0);
  return {
    version: headerInteger(wire, 'version', 2),
    height: headerInteger(wire, 'height', 8),
    previous: headerBytes(wire, 'previous', 32),
    anchor: headerBytes(wire, 'anchor', 32),
    nonce: headerInteger(wire, 'nonce', 8),
    timestamp: headerInteger(wire, 'timestamp', 8),
    target: headerInteger(wire, 'target', 8),
    coinbase,
    transaction_root: headerBytes(wire, 'transaction_root', 32),
    state_root: stateRoot,
  };
}

function u16le(value) {
  const out = Buffer.alloc(2);
  out.writeUInt16LE(Number(value));
  return out;
}

function u64le(value) {
  const out = Buffer.alloc(8);
  out.writeBigUInt64LE(BigInt(value));
  return out;
}

/** The consensus block hash of one decoded header: SHA-256 over the little-endian layout. */
export function headerHash(fields) {
  const hasher = crypto.createHash('sha256');
  hasher.update(u16le(fields.version));
  hasher.update(u64le(fields.height));
  hasher.update(fields.previous);
  hasher.update(fields.anchor);
  hasher.update(u64le(fields.nonce));
  hasher.update(u64le(fields.timestamp));
  hasher.update(u64le(fields.target));
  hasher.update(fields.coinbase);
  hasher.update(fields.transaction_root);
  hasher.update(fields.state_root);
  return hasher.digest();
}

/** The header wire object for one decoded header (the inverse of `decodeHeader`). */
export function encodeHeader(fields) {
  return {
    version: Number(fields.version),
    height: Number(fields.height),
    previous: hex(fields.previous),
    anchor: hex(fields.anchor),
    nonce: Number(fields.nonce),
    timestamp: Number(fields.timestamp),
    target: Number(fields.target),
    coinbase: hex(fields.coinbase),
    transaction_root: hex(fields.transaction_root),
    state_root: hex(fields.state_root),
  };
}

// --------------------------------------------------------------- handshake

/**
 * Complete the client side of the handshake on an open socket.
 *
 * Returns `{ session, peerIdentity, transcript }`. The peer's identity is authenticated by
 * the Ed25519 signature over the transcript; `trust` (an array of 32-byte public keys) is the
 * optional local allowlist, and an empty/absent list means open enrollment (authenticate all,
 * authorise all) exactly as the server's default does.
 */
export async function handshakeClient(socket, {
  identity = generateIdentity(), trust = null, timeoutMs = 30_000,
} = {}) {
  const reader = new Reader(socket, timeoutMs);
  const ephemeral = generateX25519();
  const mlkem = generateMlkem();
  const nonce = crypto.randomBytes(NONCE_BYTES);

  await sendBytes(socket, encodeClearFrame({
    type: 'p2p.client',
    proto: PROTOCOL_VERSION,
    kex: HYBRID_KEX,
    identity: hex(identity.publicKey),
    ephemeral: hex(ephemeral.publicKey),
    mlkem: hex(mlkem.publicKey),
    nonce: hex(nonce),
  }, HANDSHAKE_MAX));

  const reply = await readClearFrame(reader, HANDSHAKE_MAX);
  if (reply.type === 'p2p.refused') {
    throw new PeerError(`the peer refused the handshake: ${reply.reason ?? 'no reason given'}`);
  }
  if (reply.type !== 'p2p.server') {
    throw new PeerError(`the peer does not speak Radix p2p protocol ${PROTOCOL_VERSION} `
      + `(expected a signed p2p.server handshake, got ${JSON.stringify(reply.type)})`);
  }
  if (reply.proto !== PROTOCOL_VERSION) {
    throw new PeerError(`the peer speaks p2p protocol ${JSON.stringify(reply.proto)}; this node `
      + `speaks protocol ${PROTOCOL_VERSION}. There is no downgrade path; upgrade both nodes.`);
  }
  if (reply.kex !== HYBRID_KEX) {
    throw new PeerError(`the peer offered key exchange ${JSON.stringify(reply.kex)}; this node `
      + `speaks only ${JSON.stringify(HYBRID_KEX)} (X25519 + ML-KEM-768).`);
  }

  const serverIdentity = field(reply, 'identity', ED25519_PUBLIC_BYTES);
  const serverEphemeral = field(reply, 'ephemeral', X25519_PUBLIC_BYTES);
  const serverNonce = field(reply, 'nonce', NONCE_BYTES);
  const serverCiphertext = field(reply, 'kem_ciphertext', MLKEM_CIPHERTEXT_BYTES);
  if (trust && trust.length > 0 && !trust.some((key) => Buffer.compare(key, serverIdentity) === 0)) {
    throw new PeerError(`the server node key ${hex(serverIdentity)} is not in this client's `
      + 'allowlist');
  }

  const transcript = handshakeTranscript({
    clientIdentity: identity.publicKey,
    serverIdentity,
    clientEphemeral: ephemeral.publicKey,
    serverEphemeral,
    clientNonce: nonce,
    serverNonce,
    clientMlkemPublic: mlkem.publicKey,
    serverMlkemCiphertext: serverCiphertext,
  });

  const serverSignature = field(reply, 'signature', ED25519_SIGNATURE_BYTES);
  if (!ed25519Verify(serverIdentity, serverSignature, serverAuthMessage(transcript))) {
    throw new PeerError(`the peer claimed node key ${hex(serverIdentity)} but did not prove `
      + 'possession of it');
  }

  const xShared = x25519Shared(ephemeral.privateKey, serverEphemeral);
  const mlkemShared = await mlkemDecapsulate(mlkem.privateKey, serverCiphertext);
  const keys = sessionKeys(hybridSharedSecret(Buffer.from(xShared), Buffer.from(mlkemShared)),
                           transcript);

  await sendBytes(socket, encodeClearFrame({
    type: 'p2p.finish',
    signature: hex(ed25519Sign(identity.privateKey, clientAuthMessage(transcript))),
  }, HANDSHAKE_MAX));

  const session = new Session(socket, {
    reader,
    sendKey: keys.clientToServer,
    receiveKey: keys.serverToClient,
    transcript,
    localIdentity: identity,
    peerIdentity: serverIdentity,
  });
  return { session, peerIdentity: serverIdentity, transcript };
}

function field(frame, name, length) {
  const value = frame[name];
  if (typeof value !== 'string') throw new PeerError(`handshake frame has no ${JSON.stringify(name)} field`);
  const raw = unhex(value, `handshake field ${JSON.stringify(name)}`);
  if (length !== undefined && raw.length !== length) {
    throw new PeerError(`handshake field ${JSON.stringify(name)} is ${raw.length} bytes, not ${length}`);
  }
  return raw;
}

// ------------------------------------------------------------------- session

/** One encrypted, replay-resistant connection: two directions, two counters, one transcript. */
export class Session {
  constructor(socket, { reader, sendKey, receiveKey, transcript, localIdentity = null, peerIdentity = null }) {
    this.socket = socket;
    this.reader = reader;
    this.sendKey = sendKey;
    this.receiveKey = receiveKey;
    this.transcript = transcript;
    this.localIdentity = localIdentity;
    this.peerIdentity = peerIdentity;
    this.sessionId = hex(transcript);
    this.sendSeq = 0n;
    this.receiveSeq = 0n;
  }

  /** Encrypt and frame one message, consuming the next sequence number. */
  seal(message) {
    for (const reserved of ['seq', 'mac']) {
      if (Object.prototype.hasOwnProperty.call(message, reserved)) {
        throw new PeerError(`a peer message may not set the retired transport field ${JSON.stringify(reserved)}`);
      }
    }
    this.sendSeq += 1n;
    return sealFrame(this.sendKey, this.transcript, this.sendSeq, message);
  }

  async send(message) {
    await sendBytes(this.socket, this.seal(message));
  }

  async sendRefusal(reason) {
    try {
      await this.send({ type: 'p2p.refused', reason });
    } catch {
      // best effort: the caller is about to drop the connection
    }
  }

  async receive() {
    const payload = await readPayload(this.reader, MAX_MESSAGE);
    const { sequence, frame } = openSessionPayload(payload, {
      key: this.receiveKey,
      transcript: this.transcript,
      expectedSequence: this.receiveSeq + 1n,
    });
    if (frame.type === 'p2p.refused') {
      throw new PeerError(`the peer refused the message: ${frame.reason ?? 'no reason given'}`);
    }
    if (frame.type === 'p2p.client' || frame.type === 'p2p.server' || frame.type === 'p2p.finish') {
      throw new PeerError('the peer sent a handshake frame on an established session');
    }
    this.receiveSeq = sequence;
    return frame;
  }

  /** Send one request and read one reply, the ordinary request/response shape. */
  async request(message) {
    await this.send(message);
    return this.receive();
  }
}

// ----------------------------------------------------------------- io helpers

function sendBytes(socket, data) {
  return new Promise((resolve, reject) => {
    const onError = (error) => { cleanup(); reject(new PeerError(`the peer connection failed: ${error.message}`)); };
    const cleanup = () => socket.removeListener('error', onError);
    socket.once('error', onError);
    socket.write(data, (error) => {
      cleanup();
      if (error) reject(new PeerError(`the peer connection failed: ${error.message}`));
      else resolve();
    });
  });
}

/** Open a TCP connection; the caller owns the returned socket (and its reader). */
export function connect(host, port, timeoutMs = 30_000) {
  return new Promise((resolve, reject) => {
    const socket = net.createConnection({ host, port });
    const timer = setTimeout(() => {
      socket.destroy();
      reject(new PeerError(`cannot reach ${host}:${port}: timed out after ${timeoutMs} ms`));
    }, timeoutMs);
    socket.once('connect', () => { clearTimeout(timer); resolve(socket); });
    socket.once('error', (error) => {
      clearTimeout(timer);
      reject(new PeerError(`cannot reach ${host}:${port}: ${error.message}`));
    });
  });
}
