#!/usr/bin/env node
// An independent implementation of this chain's hashing layer, written in JavaScript from the
// specification rather than from `radix_testnet/chain.py`, and checked against every committed vector.
//
// C-15's finding was that Python and Rust share one author and one mental model, so a differential test can pass
// while both are wrong about the same rule. This is the third implementation the item asks for: it re-derives
//
//   * the canonical transaction encoding and the transaction id,
//   * the sorted-leaf Merkle roots (leaf/node/empty domain prefixes),
//   * the block header bytes and the block hash,
//
// in a different language with a different hash library (Node's crypto), and compares against
// `docs/vectors/consensus-v1.json`. It deliberately stops at the hashing layer: the lattice proof itself has no
// JavaScript implementation, and the wire-format vectors are covered by the Python/Rust differential suite.
//
// Usage: node tools/spec/hash_vectors.mjs [--vectors PATH] [--json]
// Exit code 0 when every vector agrees, 1 when any disagrees.

import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import path from "node:path";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const REPO = path.resolve(HERE, "..", "..");

const LEAF_PREFIX = Buffer.from([0x00]);
const NODE_PREFIX = Buffer.from([0x01]);
const EMPTY_PREFIX = Buffer.from([0x02]);
const TXID_DOMAIN = Buffer.from("radix/txid/v1", "utf8");

function sha256(...chunks) {
  const hash = createHash("sha256");
  for (const chunk of chunks) hash.update(chunk);
  return hash.digest();
}

function sha3(...chunks) {
  const hash = createHash("sha3-256");
  for (const chunk of chunks) hash.update(chunk);
  return hash.digest();
}

// Canonical JSON: keys sorted at every level, no whitespace. This mirrors
// `json.dumps(payload, sort_keys=True, separators=(",", ":"))`, which is the one encoder the id is derived from.
function canonicalJson(value) {
  if (value === null || typeof value === "boolean") return JSON.stringify(value);
  if (typeof value === "number") {
    if (!Number.isInteger(value)) throw new Error(`canonical JSON has a non-integer number: ${value}`);
    return String(value);
  }
  if (typeof value === "string") return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map(canonicalJson).join(",")}]`;
  if (typeof value === "object") {
    const keys = Object.keys(value).sort();
    return `{${keys.map((key) => `${JSON.stringify(key)}:${canonicalJson(value[key])}`).join(",")}}`;
  }
  throw new Error(`canonical JSON cannot encode ${typeof value}`);
}

function leafHash(payload) {
  return sha3(LEAF_PREFIX, payload);
}

function merkleRoot(leaves) {
  if (leaves.length === 0) return sha3(EMPTY_PREFIX);
  for (const leaf of leaves) {
    if (leaf.length !== 32) throw new Error(`a leaf must be 32 bytes, got ${leaf.length}`);
  }
  let level = [...leaves].sort(Buffer.compare);
  while (level.length > 1) {
    const next = [];
    for (let index = 0; index + 1 < level.length; index += 2) {
      next.push(sha3(NODE_PREFIX, level[index], level[index + 1]));
    }
    if (level.length % 2) next.push(level[level.length - 1]); // promoted, not duplicated
    level = next;
  }
  return level[0];
}

function merkleRootOfPayloads(payloads) {
  return merkleRoot(payloads.map(leafHash));
}

function transactionId(payload) {
  return sha256(TXID_DOMAIN, Buffer.from(canonicalJson(payload), "utf8"));
}

// An unsigned 64-bit integer as 8 little-endian bytes. JavaScript numbers are exact only to 2^53, so this refuses
// rather than silently rounding a header field.
function u64le(value) {
  if (!Number.isInteger(value) || value < 0 || value > Number.MAX_SAFE_INTEGER) {
    throw new Error(`header field ${value} is not an exactly representable non-negative integer`);
  }
  const buffer = Buffer.alloc(8);
  buffer.writeBigUInt64LE(BigInt(value), 0);
  return buffer;
}

function u16le(value) {
  const buffer = Buffer.alloc(2);
  buffer.writeUInt16LE(value, 0);
  return buffer;
}

function headerBytes(fields) {
  const transactionRoot = merkleRootOfPayloads(
    fields.transactions.map((payload) => Buffer.from(canonicalJson(payload), "utf8")),
  );
  return Buffer.concat([
    u16le(fields.version),
    u64le(fields.height),
    Buffer.from(fields.previous, "hex"),
    Buffer.from(fields.anchor, "hex"),
    u64le(fields.nonce),
    u64le(fields.timestamp),
    u64le(fields.target),
    Buffer.from(fields.coinbase, "hex"),
    transactionRoot,
    Buffer.from(fields.state_root, "hex"),
  ]);
}

function blockHash(fields) {
  return sha256(headerBytes(fields));
}

function main() {
  const argv = process.argv.slice(2);
  let vectorsPath = path.join(REPO, "docs", "vectors", "consensus-v1.json");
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

  const vectors = JSON.parse(readFileSync(vectorsPath, "utf8"));
  const checks = [];
  const failures = [];

  function check(kind, name, expected, actual) {
    const ok = expected === actual;
    checks.push({ kind, name, ok });
    if (!ok) failures.push({ kind, name, expected, actual });
  }

  // --- canonical encoding and transaction ids -----------------------------------------------------
  for (const [index, entry] of (vectors.transactions ?? []).entries()) {
    check("canonical", `transaction[${index}]`, entry.canonical, canonicalJson(entry.payload));
    check("txid", `transaction[${index}]`, entry.id, transactionId(entry.payload).toString("hex"));
  }

  // --- Merkle roots --------------------------------------------------------------------------------
  for (const entry of vectors.merkle ?? []) {
    const payloads = entry.payloads.map((hex) => Buffer.from(hex, "hex"));
    check("merkle", entry.name, entry.root, merkleRootOfPayloads(payloads).toString("hex"));
  }

  // --- block hashes --------------------------------------------------------------------------------
  for (const [index, entry] of (vectors.header ?? []).entries()) {
    check("block_hash", `header[${index}]`, entry.block_hash, blockHash(entry.fields).toString("hex"));
  }

  const passed = checks.filter((check) => check.ok).length;
  const summary = {
    vectors: vectorsPath,
    checks: checks.length,
    passed,
    failed: failures.length,
    kinds: [...new Set(checks.map((check) => check.kind))],
  };

  if (asJson) {
    console.log(JSON.stringify({ ...summary, failures }, null, 2));
  } else if (failures.length === 0) {
    console.log(
      `hash vectors agree: ${passed}/${checks.length} checks across ${summary.kinds.join(", ")}`,
    );
  } else {
    console.error(`hash vectors disagree: ${failures.length} of ${checks.length} checks failed`);
    for (const failure of failures.slice(0, 10)) {
      console.error(`  ${failure.kind} ${failure.name}: expected ${failure.expected}, got ${failure.actual}`);
    }
  }
  process.exit(failures.length === 0 ? 0 : 1);
}

main();
