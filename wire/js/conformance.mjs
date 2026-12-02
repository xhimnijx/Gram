// Conformance checker: the independent Node.js implementation against the committed vectors.
//
//   node wire/js/conformance.mjs [docs/vectors/wire-v5.json]
//
// This does not talk to the Python implementation at all. It reads the self-describing vectors
// and re-derives every output from the stored inputs with `node:crypto` + the rules in
// `docs/WIRE-PROTOCOL.md` (implemented in `p2p.mjs`). If this passes, the document is sufficient
// for a second implementation to reproduce the protocol's cryptographic and encoding behaviour.
// The live handshake against a real node is `interop.mjs` (run by the pytest suite).

import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import {
  PROTOCOL_VERSION, HYBRID_KEX, MAX_MESSAGE, HANDSHAKE_MAX, SEQUENCE_BYTES, AEAD_NONCE_BYTES,
  AEAD_TAG_BYTES, AEAD_KEY_BYTES, FRAME_OVERHEAD, INVENTORY_HASH_BYTES, INV_MAX_BLOCKS,
  INV_MAX_TXS, GETDATA_MAX_BLOCKS, GETDATA_MAX_TXS, GETDATA_MAX_BYTES, MEMPOOL_SYNC_MAX,
  SYNC_HEADER_MAX, SYNC_MAX_HEADERS, SYNC_MAX_HEADER_BATCHES, SYNC_MAX_BODY_ROUNDS,
  SYNC_TIMEOUT, GETCHAIN_MAX_BLOCKS, GETCHAIN_MAX_BYTES, CHECKPOINT_MAX_BYTES, GOSSIP_TIMEOUT,
  GOSSIP_VERIFY_TIMEOUT, ED25519_PUBLIC_BYTES, ED25519_SIGNATURE_BYTES, X25519_PUBLIC_BYTES,
  X25519_SHARED_SECRET_BYTES, NONCE_BYTES, MLKEM_PUBLIC_BYTES, MLKEM_CIPHERTEXT_BYTES,
  MLKEM_SHARED_SECRET_BYTES, HYBRID_SHARED_SECRET_BYTES, MAX_HEADER_COINBASE_BYTES, LABELS,
  PeerError, hex, unhex, encodeClearFrame, decodeClearFrame, decodeInventory, encodeInventory,
  decodeHeader, headerHash, handshakeTranscript, clientAuthMessage, serverAuthMessage,
  sessionKeys, hybridSharedSecret, frameNonce, frameAad, sealFrame, openFrame,
  openSessionPayload, REJECT, identityFromSeed, x25519FromSeed, x25519Shared, ed25519Sign,
  ed25519Verify,
} from './p2p.mjs';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const DEFAULT_VECTORS = path.resolve(HERE, '..', '..', 'docs', 'vectors', 'wire-v5.json');

let failures = 0;
let checks = 0;

function check(condition, label, detail = '') {
  checks += 1;
  if (condition) return;
  failures += 1;
  console.error(`FAIL ${label}${detail ? `: ${detail}` : ''}`);
}

function checkAll(condition) {
  check(condition, 'unexpected');
}

function equal(actual, expected, label) {
  const a = JSON.stringify(actual);
  const b = JSON.stringify(expected);
  check(a === b, label, a === b ? '' : `got ${a.slice(0, 400)} expected ${b.slice(0, 400)}`);
}

function throws(fn, label, rejectKind = null) {
  try {
    fn();
  } catch (error) {
    if (rejectKind) check(error.reject === rejectKind, `${label} (reject kind)`,
                         `got ${error.reject}, expected ${rejectKind}`);
    return;
  }
  check(false, label, 'no error was raised');
}

function section(title) {
  console.log(`-- ${title}`);
}

function run(vectors) {
  section('protocol constants');
  equal(PROTOCOL_VERSION, vectors.constants.protocol_version, 'PROTOCOL_VERSION');
  equal(HYBRID_KEX, vectors.constants.kex, 'HYBRID_KEX');
  const constantTable = {
    handshake_length_limit: HANDSHAKE_MAX,
    max_message: MAX_MESSAGE,
    sequence_bytes: SEQUENCE_BYTES,
    aead_nonce_bytes: AEAD_NONCE_BYTES,
    aead_tag_bytes: AEAD_TAG_BYTES,
    aead_key_bytes: AEAD_KEY_BYTES,
    frame_overhead: FRAME_OVERHEAD,
    inventory_hash_bytes: INVENTORY_HASH_BYTES,
    inv_max_blocks: INV_MAX_BLOCKS,
    inv_max_txs: INV_MAX_TXS,
    getdata_max_blocks: GETDATA_MAX_BLOCKS,
    getdata_max_txs: GETDATA_MAX_TXS,
    getdata_max_bytes: GETDATA_MAX_BYTES,
    mempool_sync_max: MEMPOOL_SYNC_MAX,
    sync_header_max: SYNC_HEADER_MAX,
    sync_max_headers: SYNC_MAX_HEADERS,
    sync_max_header_batches: SYNC_MAX_HEADER_BATCHES,
    sync_max_body_rounds: SYNC_MAX_BODY_ROUNDS,
    sync_timeout_seconds: SYNC_TIMEOUT,
    getchain_max_blocks: GETCHAIN_MAX_BLOCKS,
    getchain_max_bytes: GETCHAIN_MAX_BYTES,
    checkpoint_max_bytes: CHECKPOINT_MAX_BYTES,
    gossip_timeout_seconds: GOSSIP_TIMEOUT,
    gossip_verify_timeout_seconds: GOSSIP_VERIFY_TIMEOUT,
    ed25519_public_bytes: ED25519_PUBLIC_BYTES,
    ed25519_signature_bytes: ED25519_SIGNATURE_BYTES,
    x25519_public_bytes: X25519_PUBLIC_BYTES,
    x25519_shared_secret_bytes: X25519_SHARED_SECRET_BYTES,
    nonce_bytes: NONCE_BYTES,
    mlkem_public_bytes: MLKEM_PUBLIC_BYTES,
    mlkem_ciphertext_bytes: MLKEM_CIPHERTEXT_BYTES,
    mlkem_shared_secret_bytes: MLKEM_SHARED_SECRET_BYTES,
    hybrid_shared_secret_bytes: HYBRID_SHARED_SECRET_BYTES,
    max_header_coinbase_bytes: MAX_HEADER_COINBASE_BYTES,
  };
  for (const [key, value] of Object.entries(constantTable)) {
    equal(value, vectors.constants[key], `constant ${key}`);
  }

  section('domain separators');
  const labels = {
    transcript: LABELS.transcript, client_auth: LABELS.clientAuth, server_auth: LABELS.serverAuth,
    session_info_c2s: LABELS.c2s, session_info_s2c: LABELS.s2c, frame_aad: LABELS.frameAad,
  };
  for (const [name, value] of Object.entries(labels)) {
    equal(hex(value), vectors.domain_separators[name].hex, `label ${name}`);
  }

  section('handshake transcript, auth messages and signatures');
  const inputs = vectors.handshake.transcript.inputs;
  const transcript = handshakeTranscript({
    clientIdentity: unhex(inputs.client_identity_hex),
    serverIdentity: unhex(inputs.server_identity_hex),
    clientEphemeral: unhex(inputs.client_ephemeral_hex),
    serverEphemeral: unhex(inputs.server_ephemeral_hex),
    clientNonce: unhex(inputs.client_nonce_hex),
    serverNonce: unhex(inputs.server_nonce_hex),
    clientMlkemPublic: unhex(inputs.client_mlkem_public_hex),
    serverMlkemCiphertext: unhex(inputs.server_mlkem_ciphertext_hex),
  });
  equal(hex(transcript), vectors.handshake.transcript.transcript_hex, 'transcript');
  equal(hex(clientAuthMessage(transcript)), vectors.handshake.auth_messages.client_hex,
        'client auth message');
  equal(hex(serverAuthMessage(transcript)), vectors.handshake.auth_messages.server_hex,
        'server auth message');

  const client = identityFromSeed(unhex(vectors.handshake.identities.client_seed_hex));
  const server = identityFromSeed(unhex(vectors.handshake.identities.server_seed_hex));
  equal(hex(client.publicKey), vectors.handshake.identities.client_public_hex, 'client public key');
  equal(hex(server.publicKey), vectors.handshake.identities.server_public_hex, 'server public key');
  const clientSignature = ed25519Sign(client.privateKey, clientAuthMessage(transcript));
  const serverSignature = ed25519Sign(server.privateKey, serverAuthMessage(transcript));
  equal(hex(clientSignature), vectors.handshake.signatures.client_signature_hex,
        'client signature');
  equal(hex(serverSignature), vectors.handshake.signatures.server_signature_hex,
        'server signature');
  check(ed25519Verify(server.publicKey, serverSignature, serverAuthMessage(transcript)),
        'server signature verifies');
  check(!ed25519Verify(server.publicKey, serverSignature, clientAuthMessage(transcript)),
        'server signature is role-labelled (does not verify over client label)');

  section('handshake frames');
  for (const [name, message] of Object.entries(vectors.handshake.messages)) {
    const frameHex = vectors.handshake.frames[`${name}_hex`];
    equal(hex(encodeClearFrame(message, HANDSHAKE_MAX)), frameHex, `${name} frame bytes`);
    equal(decodeClearFrame(unhex(frameHex).subarray(4)), message, `${name} frame round-trip`);
  }

  section('X25519 and hybrid shared secret');
  const x = vectors.crypto.x25519;
  const clientX = x25519FromSeed(unhex(x.private_seed_hex));
  const serverX = x25519FromSeed(unhex(x.peer_private_seed_hex));
  equal(hex(clientX.publicKey), x.public_hex, 'X25519 client public key');
  equal(hex(serverX.publicKey), x.peer_public_hex, 'X25519 server public key');
  const xShared = x25519Shared(clientX.privateKey, unhex(x.peer_public_hex));
  equal(hex(xShared), x.shared_secret_hex, 'X25519 shared secret');
  const mlkem = vectors.crypto.mlkem768;
  check(unhex(mlkem.public_key_hex).length === MLKEM_PUBLIC_BYTES, 'ML-KEM public key size');
  check(unhex(mlkem.ciphertext_hex).length === MLKEM_CIPHERTEXT_BYTES, 'ML-KEM ciphertext size');
  check(unhex(mlkem.shared_secret_hex).length === MLKEM_SHARED_SECRET_BYTES,
        'ML-KEM shared secret size');
  const hybrid = hybridSharedSecret(xShared, unhex(mlkem.shared_secret_hex));
  equal(hex(hybrid), vectors.crypto.hybrid_shared_secret_hex, 'hybrid shared secret');
  // The committed ML-KEM encapsulation was produced by the Python implementation. Decapsulating
  // it needs the seed-derived private key, which node:crypto cannot import (no from-seed API);
  // that cross-implementation direction is proven by the live interop test, where this client
  // decapsulates a real node's ciphertext and the session only works if both halves match.

  section('session keys (HKDF)');
  const keys = sessionKeys(hybrid, transcript);
  equal(hex(keys.clientToServer), vectors.crypto.session_keys.client_to_server_hex, 'c2s key');
  equal(hex(keys.serverToClient), vectors.crypto.session_keys.server_to_client_hex, 's2c key');

  section('nonces and associated data');
  for (const vector of vectors.aead.nonces) {
    const sequence = BigInt(`0x${vector.sequence_hex}`);
    equal(hex(frameNonce(sequence)), vector.nonce_hex, `nonce for sequence ${vector.sequence_hex}`);
    equal(hex(frameAad(transcript, sequence)), vector.aad_hex,
          `AAD for sequence ${vector.sequence_hex}`);
  }

  section('AEAD session frames');
  for (const frame of vectors.aead.frames) {
    const key = unhex(frame.key_hex);
    const frameTranscript = unhex(frame.transcript_hex);
    const sealed = sealFrame(key, frameTranscript, frame.sequence, frame.message);
    equal(hex(sealed), frame.frame_hex, `frame ${frame.name}`);
    equal(openFrame(key, frameTranscript, frame.sequence,
                    unhex(frame.frame_hex).subarray(4 + SEQUENCE_BYTES)),
          frame.message, `frame ${frame.name} opens`);
    // The length prefix counts the sequence and the ciphertext, not itself.
    equal(unhex(frame.frame_hex).readUInt32BE(0), unhex(frame.frame_hex).length - 4,
          `frame ${frame.name} length prefix`);
  }
  check(vectors.aead.frames[0].frame_hex !== vectors.aead.frames.at(-1).frame_hex,
        'the two directions produce different ciphertext');

  section('AEAD rejection rules');
  for (const vector of vectors.aead.rejections) {
    const key = unhex(vector.key_hex);
    const frameTranscript = unhex(vector.transcript_hex);
    if (vector.kind === 'open') {
      throws(() => openFrame(key, frameTranscript, vector.sequence,
                             unhex(vector.ciphertext_hex)),
             `rejection ${vector.name}`);
    } else {
      throws(() => openSessionPayload(unhex(vector.payload_hex), {
        key, transcript: frameTranscript, expectedSequence: vector.expected_sequence,
      }), `rejection ${vector.name}`, vector.expected);
    }
  }

  section('header encoding and hash');
  const header = vectors.header;
  const fields = decodeHeader(header.wire);
  equal(hex(headerHash(fields)), header.hash_hex, 'header hash');
  for (const rejection of header.rejections) {
    throws(() => decodeHeader(rejection.wire), `header rejection ${rejection.name}`);
  }

  section('inventory encoding');
  equal(encodeInventory(vectors.inventory.encode.input), vectors.inventory.encode.output,
        'inventory encode');
  for (const vector of vectors.inventory.decode_valid) {
    equal(decodeInventory(vector.message, vector.field, vector.limit).map(hex),
          vector.decoded_hex, `inventory decode ${JSON.stringify(vector.message)}`);
  }
  for (const vector of vectors.inventory.decode_rejections) {
    throws(() => decodeInventory(vector.message, vector.field, vector.limit),
           `inventory rejection ${vector.name}`);
  }

  section('version negotiation vectors');
  equal(PROTOCOL_VERSION, vectors.version_negotiation.current, 'current version');
  for (const refusal of vectors.version_negotiation.server_refusals) {
    const frame = unhex(refusal.frame_hex);
    equal(frame.readUInt32BE(0), frame.length - 4, `${refusal.name} length prefix`);
    equal(frame[4], 0x7b, `${refusal.name} is cleartext JSON (starts with '{')`);
    const message = decodeClearFrame(frame.subarray(4));
    equal(message.type, 'p2p.refused', `${refusal.name} refusal type`);
    equal(message.reason, refusal.reason, `${refusal.name} refusal reason`);
    check(message.signature === undefined, `${refusal.name} refusal is unsigned`);
    for (const token of refusal.must_contain) {
      check(refusal.reason.includes(token),
            `${refusal.name} refusal says ${JSON.stringify(token)}`);
    }
  }
  const clientRaises = vectors.version_negotiation.client_refuses_server_v3.raised;
  check(clientRaises.includes('protocol 3'), 'client-side version refusal names protocol 3');
  check(/upgrade both nodes/.test(clientRaises), 'client-side version refusal says upgrade');

  section('message set');
  const documentedTypes = new Set(vectors.messages.map((entry) => entry.type));
  for (const required of ['hello', 'getchain', 'getheaders', 'getcheckpoint', 'getpeers', 'inv',
                          'getmempool', 'getdata', 'data', 'block', 'tx', 'error', 'ok',
                          'p2p.refused']) {
    check(documentedTypes.has(required), `message type documented: ${required}`);
  }
  check(vectors.not_specified.length >= 5, 'the document states what it does not specify');
}

function main() {
  const target = process.argv[2] ? path.resolve(process.argv[2]) : DEFAULT_VECTORS;
  const vectors = JSON.parse(fs.readFileSync(target, 'utf8'));
  console.log(`wire conformance: ${target}`);
  run(vectors);
  const verdict = failures === 0 ? 'PASS' : 'FAIL';
  console.log(`${verdict}: ${checks - failures}/${checks} checks passed`);
  process.exit(failures === 0 ? 0 : 1);
}

main();
