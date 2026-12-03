// An independent implementation of the **wire codec** (C-15's remaining clause), written in JavaScript from
// `docs/WIRE-PROTOCOL.md` and checked against every committed wire vector.
//
// The hashing layer already has a third implementation (`hash_vectors.mjs`). This file covers the layer where a shared
// misunderstanding is most dangerous and where there is currently **no** independent implementation at all: the Rust
// side has no transaction codec, so the Python codec is the only one. It re-derives, in a different language:
//
//   * the consensus header bytes and block hash from a wire header dict, and refuses the documented malformed forms;
//   * the inventory encoding/decoding rules, their length limits, and the documented rejection cases;
//   * the handshake transcript: SHA-256 over the tagged, u16be length-prefixed parts;
//   * the hybrid session-key derivation: HKDF-SHA256(IKM = hybrid secret, salt = transcript, info = c2s/s2c label);
//   * the X25519 shared secret of the vector key pair, and both Ed25519 handshake signatures;
//   * the AEAD nonce and AAD for every vectorised sequence, and the opening of every committed frame (AES-256-GCM),
//     including every documented rejection case;
//   * the cleartext handshake frames (u32be length + canonical JSON).
//
// **Not covered, stated rather than implied:** ML-KEM-768 decapsulation. Node has no ML-KEM API, so the hybrid secret's
// second half is taken from the vector and only the HKDF step that consumes it is re-derived. The primitives that Node
// does provide (X25519, Ed25519, AES-256-GCM, HKDF-SHA256, SHA-256) are checked against the vectors rather than trusted.
//
// Usage: node tools/spec/wire_vectors.mjs [--vectors PATH] [--json]
// Exit: 0 every vector agrees; 1 a vector disagrees; 2 the checker could not run meaningfully.

import { createDecipheriv, createHash, createHmac, createPrivateKey, createPublicKey, diffieHellman, hkdfSync, verify as verifySignature } from "node:crypto";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import path from "node:path";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const REPO = path.resolve(HERE, "..", "..");

class CheckerError extends Error {}

// ------------------------------------------------------------------------------------- little helpers
function hexBytes(hex, expectedLength, what) {
  if (typeof hex !== "string" || !/^[0-9a-fA-F]*$/.test(hex) || hex.length % 2 !== 0) {
    throw new CheckerError(`${what}: not an even-length hex string`);
  }
  const buffer = Buffer.from(hex, "hex");
  if (expectedLength !== undefined && buffer.length !== expectedLength) {
    throw new CheckerError(`${what}: ${buffer.length} bytes, expected ${expectedLength}`);
  }
  return buffer;
}

function isNonNegativeInt(value) {
  return typeof value === "number" && Number.isSafeInteger(value) && value >= 0;
}

function u16be(value) {
  const buffer = Buffer.alloc(2);
  buffer.writeUInt16BE(value, 0);
  return buffer;
}

function u32be(value) {
  const buffer = Buffer.alloc(4);
  buffer.writeUInt32BE(value, 0);
  return buffer;
}

function u64be(value) {
  if (!isNonNegativeInt(value)) throw new CheckerError(`${value} is not a safe non-negative integer`);
  const buffer = Buffer.alloc(8);
  buffer.writeBigUInt64BE(BigInt(value), 0);
  return buffer;
}

// The AEAD sequence is a u64 and the vectors include values a JS number cannot hold; those paths take the exact bytes.
function u64BytesFromHex(hex, what) {
  return hexBytes(hex, 8, what);
}

function u16le(value) {
  const buffer = Buffer.alloc(2);
  buffer.writeUInt16LE(value, 0);
  return buffer;
}

function u64le(value, what) {
  if (!isNonNegativeInt(value)) throw new CheckerError(`${what} ${value} is not a safe non-negative integer`);
  const buffer = Buffer.alloc(8);
  buffer.writeBigUInt64LE(BigInt(value), 0);
  return buffer;
}

function sha256(...chunks) {
  const hash = createHash("sha256");
  for (const chunk of chunks) hash.update(chunk);
  return hash.digest();
}

// Canonical JSON, matching the project's one encoder: sorted keys, no whitespace, ASCII only.
function canonicalJson(value) {
  if (value === null) return "null";
  if (value === true) return "true";
  if (value === false) return "false";
  if (typeof value === "number") {
    if (!Number.isSafeInteger(value)) throw new CheckerError(`canonical JSON cannot encode ${value}`);
    return String(value);
  }
  if (typeof value === "string") return JSON.stringify(value); // ASCII wire bodies only; validated below
  if (Array.isArray(value)) return `[${value.map(canonicalJson).join(",")}]`;
  if (typeof value === "object") {
    const keys = Object.keys(value).sort();
    return `{${keys.map((key) => `${JSON.stringify(key)}:${canonicalJson(value[key])}`).join(",")}}`;
  }
  throw new CheckerError(`canonical JSON cannot encode ${typeof value}`);
}

// --------------------------------------------------------------------------------------- test objects
const checks = [];
const failures = [];
const skipped = [];

function check(kind, name, expected, actual) {
  if (expected === actual) {
    checks.push({ kind, name });
  } else {
    checks.push({ kind, name });
    failures.push({ kind, name, expected: String(expected).slice(0, 160), actual: String(actual).slice(0, 160) });
  }
}

function checkTrue(kind, name, condition, detail) {
  check(kind, name, true, condition === true ? true : `refused: ${detail}`);
}

function expectRefusal(kind, name, action) {
  try {
    action();
  } catch (error) {
    if (error instanceof CheckerError) {
      checks.push({ kind, name });
      return;
    }
    failures.push({ kind, name, expected: "a refusal", actual: `unexpected error: ${error.message}` });
    checks.push({ kind, name });
    return;
  }
  checks.push({ kind, name });
  failures.push({ kind, name, expected: "a refusal", actual: "accepted" });
}

// -------------------------------------------------------------------------------------------- header
function headerBytes(wire, constants) {
  const required = ["version", "height", "previous", "anchor", "nonce", "timestamp", "target", "coinbase", "transaction_root", "state_root"];
  for (const field of required) {
    if (!(field in wire)) throw new CheckerError(`header is missing ${field}`);
  }
  if (typeof wire.version !== "number" || !Number.isInteger(wire.version) || wire.version < 0 || wire.version > 0xffff) {
    throw new CheckerError("header version is not an integer in u16 range");
  }
  if (!isNonNegativeInt(wire.height)) throw new CheckerError("header height is not a non-negative safe integer");
  for (const field of ["nonce", "timestamp", "target"]) {
    if (!isNonNegativeInt(wire[field])) throw new CheckerError(`header ${field} is not a non-negative safe integer`);
  }
  const previous = hexBytes(wire.previous, 32, "header previous");
  const anchor = hexBytes(wire.anchor, 32, "header anchor");
  const transactionRoot = hexBytes(wire.transaction_root, 32, "header transaction_root");
  const stateRoot = hexBytes(wire.state_root, 32, "header state_root");
  const coinbase = hexBytes(wire.coinbase, undefined, "header coinbase");
  const limit = constants.max_header_coinbase_bytes;
  if (limit !== undefined && coinbase.length > limit) {
    throw new CheckerError(`header coinbase is ${coinbase.length} bytes, over the ${limit}-byte limit`);
  }
  return Buffer.concat([
    u16le(wire.version),
    u64le(wire.height, "header height"),
    previous,
    anchor,
    u64le(wire.nonce, "header nonce"),
    u64le(wire.timestamp, "header timestamp"),
    u64le(wire.target, "header target"),
    coinbase,
    transactionRoot,
    stateRoot,
  ]);
}

// ----------------------------------------------------------------------------------------- inventory
const INVENTORY_FIELD_LIMITS = { blocks: "inv_max_blocks", txs: "inv_max_txs" };

function inventoryEncode(ids) {
  return ids.map((id) => {
    const bytes = typeof id === "string" ? hexBytes(id, 32, "inventory id") : Buffer.from(id);
    if (bytes.length !== 32) throw new CheckerError("inventory id is not 32 bytes");
    return bytes.toString("hex");
  });
}

function inventoryDecode(message, field, limit) {
  if (!(field in message)) return [];
  const value = message[field];
  if (!Array.isArray(value)) throw new CheckerError(`inventory ${field} is not a list`);
  if (value.length > limit) throw new CheckerError(`inventory ${field} has ${value.length} entries, over ${limit}`);
  return value.map((entry) => {
    if (typeof entry !== "string") throw new CheckerError(`inventory ${field} entry is not a string`);
    const bytes = hexBytes(entry, 32, `inventory ${field} entry`);
    return bytes.toString("hex");
  });
}

// ---------------------------------------------------------------------------------- transcript and keys
function handshakeTranscript(inputs, constants) {
  const protocolName = constants.protocol_string; // radix-p2p/5
  const kexName = constants.kex; // x25519-mlkem768
  const parts = [
    Buffer.from(protocolName, "ascii"),
    Buffer.from(kexName, "ascii"),
    hexBytes(inputs.client_identity_hex, 32, "client identity"),
    hexBytes(inputs.server_identity_hex, 32, "server identity"),
    hexBytes(inputs.client_ephemeral_hex, 32, "client ephemeral"),
    hexBytes(inputs.server_ephemeral_hex, 32, "server ephemeral"),
    hexBytes(inputs.client_nonce_hex, 32, "client nonce"),
    hexBytes(inputs.server_nonce_hex, 32, "server nonce"),
    hexBytes(inputs.client_mlkem_public_hex, 1184, "client ML-KEM public key"),
    hexBytes(inputs.server_mlkem_ciphertext_hex, 1088, "server ML-KEM ciphertext"),
  ];
  const body = [];
  for (const part of parts) body.push(u16be(part.length), part);
  return sha256(Buffer.from("radix/p2p/transcript/v5\u0000", "ascii"), ...body);
}

function rawX25519Private(seedHex) {
  const prefix = Buffer.from("302e020100300506032b656e04220420", "hex");
  return createPrivateKey({ key: Buffer.concat([prefix, hexBytes(seedHex, 32, "x25519 seed")]), format: "der", type: "pkcs8" });
}

function rawX25519Public(publicHex) {
  const prefix = Buffer.from("302a300506032b656e032100", "hex");
  return createPublicKey({ key: Buffer.concat([prefix, hexBytes(publicHex, 32, "x25519 public")]), format: "der", type: "spki" });
}

function rawEd25519Public(publicHex) {
  const prefix = Buffer.from("302a300506032b6570032100", "hex");
  return createPublicKey({ key: Buffer.concat([prefix, hexBytes(publicHex, 32, "ed25519 public")]), format: "der", type: "spki" });
}

function hkdf32(ikm, salt, info) {
  return Buffer.from(hkdfSync("sha256", ikm, salt, Buffer.from(info, "ascii"), 32));
}

// ----------------------------------------------------------------------------------------------- AEAD
function aeadNonce(sequenceBytes) {
  return Buffer.concat([u32be(0), sequenceBytes]);
}

function aeadAAD(transcript, sequenceBytes) {
  return Buffer.concat([Buffer.from("radix/p2p/frame/v5\u0000", "ascii"), transcript, sequenceBytes]);
}

function openFrame(keyHex, transcriptHex, sequence, frameHex) {
  const key = hexBytes(keyHex, 32, "frame key");
  const transcript = hexBytes(transcriptHex, 32, "frame transcript");
  const frame = hexBytes(frameHex, undefined, "frame");
  if (frame.length < 4 + 8 + 16) throw new CheckerError("frame is too short");
  const declared = frame.readUInt32BE(0);
  const payload = frame.subarray(4);
  if (declared !== payload.length) throw new CheckerError(`frame length says ${declared}, payload is ${payload.length}`);
  const sequenceBytes = payload.subarray(0, 8);
  if (sequence !== undefined && Number(sequenceBytes.readBigUInt64BE(0)) !== sequence) {
    throw new CheckerError(`frame carries sequence ${sequenceBytes.readBigUInt64BE(0)}, expected ${sequence}`);
  }
  const ciphertext = payload.subarray(8);
  if (ciphertext.length < 16) throw new CheckerError("frame ciphertext is shorter than its tag");
  const decipher = createDecipheriv("aes-256-gcm", key, aeadNonce(sequenceBytes));
  decipher.setAAD(aeadAAD(transcript, sequenceBytes));
  decipher.setAuthTag(ciphertext.subarray(ciphertext.length - 16));
  let plaintext;
  try {
    plaintext = Buffer.concat([decipher.update(ciphertext.subarray(0, ciphertext.length - 16)), decipher.final()]);
  } catch (error) {
    throw new CheckerError(`AEAD authentication failed: ${error.message}`);
  }
  return plaintext.toString("utf8");
}

function openCleartextFrame(frameHex) {
  const frame = hexBytes(frameHex, undefined, "cleartext frame");
  if (frame.length < 4) throw new CheckerError("cleartext frame is too short");
  const declared = frame.readUInt32BE(0);
  const payload = frame.subarray(4);
  if (declared !== payload.length) throw new CheckerError(`cleartext length says ${declared}, payload is ${payload.length}`);
  return payload.toString("utf8");
}

// --------------------------------------------------------------------------------------------- driver
const argv = process.argv.slice(2);
let vectorsPath = path.join(REPO, "docs", "vectors", "wire-v5.json");
let asJson = false;
for (let index = 0; index < argv.length; index += 1) {
  if (argv[index] === "--vectors") {
    vectorsPath = path.resolve(argv[index + 1]);
    index += 1;
  } else if (argv[index] === "--json") {
    asJson = true;
  } else {
    console.error(`unknown argument: ${argv[index]}`);
    process.exit(2);
  }
}

let vectors;
try {
  vectors = JSON.parse(readFileSync(vectorsPath, "utf8"));
} catch (error) {
  console.error(`the checker could not run meaningfully: ${error.message}`);
  process.exit(2);
}

const constants = vectors.constants ?? {};

try {
  // --- header ---------------------------------------------------------------------------------------
  if (vectors.header && vectors.header.wire) {
    const encoded = headerBytes(vectors.header.wire, constants);
    check("header", "hash_input", vectors.header.hash_input_hex, encoded.toString("hex"));
    check("header", "block_hash", vectors.header.hash_hex, sha256(encoded).toString("hex"));
    for (const rejection of vectors.header.rejections ?? []) {
      expectRefusal("header_rejection", rejection.name, () => headerBytes(rejection.wire, constants));
    }
  } else {
    throw new CheckerError("missing header section");
  }

  // --- inventory ------------------------------------------------------------------------------------
  if (vectors.inventory) {
    const encode = vectors.inventory.encode;
    check("inventory", "encode", encode.output.join(","), inventoryEncode(encode.input).join(","));
    for (const valid of vectors.inventory.decode_valid ?? []) {
      check(
        "inventory",
        `decode ${valid.field}`,
        valid.decoded_hex.join(","),
        inventoryDecode(valid.message, valid.field, valid.limit).join(","),
      );
    }
    for (const rejection of vectors.inventory.decode_rejections ?? []) {
      expectRefusal("inventory_rejection", rejection.name, () => inventoryDecode(rejection.message, rejection.field, rejection.limit));
    }
  } else {
    throw new CheckerError("missing inventory section");
  }

  // --- handshake transcript -------------------------------------------------------------------------
  let transcript = null;
  if (vectors.handshake?.transcript) {
    transcript = handshakeTranscript(vectors.handshake.transcript.inputs, constants);
    check("transcript", "sha256", vectors.handshake.transcript.transcript_hex, transcript.toString("hex"));
  } else {
    throw new CheckerError("missing handshake transcript");
  }

  // --- handshake cleartext frames --------------------------------------------------------------------
  const messages = vectors.handshake?.messages ?? {};
  const framesPlain = vectors.handshake?.frames ?? {};
  for (const [name, expected] of Object.entries(messages)) {
    const frameKey = `${name}_hex`;
    if (!(frameKey in framesPlain)) continue;
    const parsed = JSON.parse(openCleartextFrame(framesPlain[frameKey]));
    check("handshake_frame", name, canonicalJson(expected), canonicalJson(parsed));
  }

  // --- X25519, Ed25519, HKDF --------------------------------------------------------------------------
  const crypto = vectors.crypto ?? {};
  if (crypto.x25519) {
    const privateKey = rawX25519Private(crypto.x25519.private_seed_hex);
    const peerPublic = rawX25519Public(crypto.x25519.peer_public_hex);
    check("x25519", "shared_secret", crypto.x25519.shared_secret_hex, diffieHellman({ privateKey, publicKey: peerPublic }).toString("hex"));
  }
  if (crypto.hybrid_shared_secret_hex && crypto.session_keys) {
    const ikm = hexBytes(crypto.hybrid_shared_secret_hex, 64, "hybrid secret");
    const salt = hexBytes(crypto.session_keys.transcript_hex, 32, "session salt");
    check("hkdf", "c2s", crypto.session_keys.client_to_server_hex, hkdf32(ikm, salt, "radix/p2p/c2s/v5").toString("hex"));
    check("hkdf", "s2c", crypto.session_keys.server_to_client_hex, hkdf32(ikm, salt, "radix/p2p/s2c/v5").toString("hex"));
  }
  const identities = vectors.handshake?.identities ?? {};
  const authMessages = vectors.handshake?.auth_messages ?? {};
  const signatures = vectors.handshake?.signatures ?? {};
  if (identities.client_public_hex && authMessages.client_hex && signatures.client_signature_hex) {
    const ok = verifySignature(
      null,
      hexBytes(authMessages.client_hex, undefined, "client auth message"),
      rawEd25519Public(identities.client_public_hex),
      hexBytes(signatures.client_signature_hex, 64, "client signature"),
    );
    checkTrue("ed25519", "client_signature", ok, "signature did not verify");
  }
  if (identities.server_public_hex && authMessages.server_hex && signatures.server_signature_hex) {
    const ok = verifySignature(
      null,
      hexBytes(authMessages.server_hex, undefined, "server auth message"),
      rawEd25519Public(identities.server_public_hex),
      hexBytes(signatures.server_signature_hex, 64, "server signature"),
    );
    checkTrue("ed25519", "server_signature", ok, "signature did not verify");
  }
  skipped.push("ML-KEM-768 decapsulation: Node has no ML-KEM API; the hybrid secret is taken from the vector and only the HKDF step that consumes it is re-derived.");

  // --- AEAD nonces, AAD, frames, rejections -----------------------------------------------------------
  const aead = vectors.aead ?? {};
  for (const entry of aead.nonces ?? []) {
    const sequenceBytes = u64BytesFromHex(entry.sequence_hex, "sequence");
    check("aead", `nonce ${entry.sequence_hex}`, entry.nonce_hex, aeadNonce(sequenceBytes).toString("hex"));
    check("aead", `aad ${entry.sequence_hex}`, entry.aad_hex, aeadAAD(transcript, sequenceBytes).toString("hex"));
  }
  for (const frame of aead.frames ?? []) {
    // A committed frame that does not open is a disagreement to report, not a reason to stop checking.
    try {
      const plaintext = openFrame(frame.key_hex, frame.transcript_hex, frame.sequence, frame.frame_hex);
      check("aead_frame", frame.name, canonicalJson(frame.message), canonicalJson(JSON.parse(plaintext)));
    } catch (error) {
      checks.push({ kind: "aead_frame", name: frame.name });
      failures.push({ kind: "aead_frame", name: frame.name, expected: "the committed frame opens", actual: error.message });
    }
  }
  for (const rejection of aead.rejections ?? []) {
    const name = rejection.name;
    if (rejection.kind === "open") {
      // A full frame is rebuilt from the documented pieces; the open must fail for the stated reason.
      expectRefusal("aead_rejection", name, () => {
        const ciphertext = hexBytes(rejection.ciphertext_hex, undefined, "ciphertext");
        const frame = Buffer.concat([u32be(8 + ciphertext.length), u64be(rejection.sequence), ciphertext]);
        openFrame(rejection.key_hex, rejection.transcript_hex, rejection.sequence, frame.toString("hex"));
      });
    } else if (rejection.kind === "receive") {
      // The payload that follows the length prefix: sequence (8) || ciphertext || tag.
      expectRefusal("aead_rejection", name, () => {
        const payload = hexBytes(rejection.payload_hex, undefined, "payload");
        if (payload.length < 8 + 16) throw new CheckerError("payload is shorter than a sequence and a tag");
        const actual = payload.readBigUInt64BE(0);
        if (actual !== BigInt(rejection.expected_sequence)) {
          throw new CheckerError(`sequence ${actual} is not the next one (${rejection.expected_sequence})`);
        }
        // A payload whose sequence IS the expected one is a valid frame, not a rejection.
      });
    } else {
      throw new CheckerError(`${name}: unknown rejection kind ${rejection.kind}`);
    }
  }
} catch (error) {
  console.error(`the checker could not run meaningfully: ${error.message}`);
  process.exit(2);
}

if (checks.length === 0) {
  console.error("the checker ran but checked nothing; that is a failure, not a pass");
  process.exit(2);
}

const passed = checks.length - failures.length;
const kinds = [...new Set(checks.map((one) => one.kind))].sort();
const summary = {
  vectors: vectorsPath,
  checks: checks.length,
  passed,
  failed: failures.length,
  kinds,
  skipped,
};

if (asJson) {
  console.log(JSON.stringify({ ...summary, failures }, null, 2));
} else if (failures.length === 0) {
  console.log(`wire vectors agree: ${passed}/${checks.length} checks across ${kinds.join(", ")}`);
  for (const note of skipped) console.log(`  skipped: ${note}`);
} else {
  console.error(`wire vectors disagree: ${failures.length} of ${checks.length} checks failed`);
  for (const failure of failures.slice(0, 12)) {
    console.error(`  ${failure.kind} ${failure.name}: expected ${failure.expected}, got ${failure.actual}`);
  }
}
process.exit(failures.length === 0 ? 0 : 1);
